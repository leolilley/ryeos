use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::status::LifecycleStatus;
use crate::{LifecycleProgressObserver, LocalLifecycleEnv};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopOptions {
    pub force: bool,
    /// How long to wait for the node to stop. No default: the caller names
    /// it (the stop command item's setting, or a flag).
    pub timeout: Duration,
}

/// The start of the error a stop gives when the node was asked to stop and
/// had not exited when the timeout ended. A reader that must tell this from
/// the stop's other failures matches on it.
pub const GRACEFUL_STOP_TIMEOUT: &str = "timed out waiting for graceful shutdown";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopReport {
    pub status: LifecycleStatus,
    pub already_stopped: bool,
    /// What the stop established about the daemon it signalled: `proven`
    /// (the node key signed its identity) or `unproven-locked` (it could not
    /// sign, and its pinned incarnation matched its lifecycle marker).
    /// `None` when no live daemon was pinned.
    pub daemon_identity: Option<String>,
}

pub async fn stop(env: &LocalLifecycleEnv, opts: StopOptions) -> Result<StopReport> {
    stop_with_progress(env, opts, None).await
}

/// Inhibit an already configured native service when complete bootstrap
/// configuration is unreadable. Without endpoints, only the protected host
/// association owns a safe process transition; a direct node must be repaired
/// before it can be authenticated and stopped.
pub async fn stop_supervised_with_invalid_config(
    app_root: &std::path::Path,
    timeout: Duration,
) -> Result<StopReport> {
    crate::init_check::require_initialized(app_root)?;
    let deadline = Instant::now() + timeout;
    let _lifecycle_lock = loop {
        match crate::LifecycleStartLock::try_acquire(app_root)? {
            Some(lock) => break lock,
            None if Instant::now() >= deadline => {
                bail!("timed out waiting for the active node lifecycle operation")
            }
            None => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    };
    let service = crate::supervision::InstalledService::discover_app_root(app_root)?.context(
        "node configuration is invalid and no protected host association exists; refusing to guess a direct daemon endpoint",
    )?;
    service.check_supervisor()?;
    service.wait_down(deadline.saturating_duration_since(Instant::now()))?;
    Ok(StopReport {
        status: LifecycleStatus::Stopped {
            app_root: app_root.to_path_buf(),
            capacity: None,
            capacity_error: None,
        },
        already_stopped: false,
        daemon_identity: None,
    })
}

pub async fn stop_with_progress(
    env: &LocalLifecycleEnv,
    opts: StopOptions,
    mut observer: Option<&mut dyn LifecycleProgressObserver>,
) -> Result<StopReport> {
    crate::init_check::require_initialized(&env.config().app_root)?;
    // Serialize start and stop through the existing node lifecycle lock. A
    // native supervisor still needs durable down intent before daemon exit;
    // this lock alone cannot inhibit its independent restart machinery.
    let lock_deadline = Instant::now() + opts.timeout;
    let _lifecycle_lock = loop {
        match env.try_acquire_start_lock()? {
            Some(lock) => break lock,
            None => {
                if Instant::now() >= lock_deadline {
                    bail!("timed out waiting for the active node lifecycle operation");
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    };
    let service = crate::supervision::InstalledService::discover(env.config())?;
    if let Some(service) = &service {
        service.check_supervisor()?;
    }
    let initial = crate::status::status(env).await?;
    observe(&mut observer, &initial);
    let pre_pinned_target = if matches!(initial, LifecycleStatus::Failed { .. }) {
        if let Some(service) = &service {
            service.request_down()?;
        }
        // A pre-control failure has already exited and therefore has no peer
        // to pin. Down intent is sufficient to inhibit another supervisor
        // attempt; retained failure testimony remains available for diagnosis.
        match pin_stoppable_daemon(env).await {
            Ok(pinned) => Some(pinned),
            Err(_) => return acknowledge_failed_start(env).await,
        }
    } else {
        None
    };
    match initial {
        LifecycleStatus::NotInitialized { .. } => {
            bail!("Ryeos is not initialized. Run: ryeos init")
        }
        status @ LifecycleStatus::Stopped { .. } => {
            if let Some(service) = &service {
                service.request_down()?;
            }
            return Ok(StopReport {
                status,
                already_stopped: true,
                daemon_identity: None,
            });
        }
        LifecycleStatus::Stale { diagnostics, .. } => {
            bail!("stale daemon metadata: {}", diagnostics.message)
        }
        LifecycleStatus::Running { .. } => {}
        // Busy-but-alive: proceed with the normal stop flow — the graceful
        // shutdown call may itself time out, after which the deadline/force
        // path below applies.
        LifecycleStatus::Unresponsive { .. } => {}
        LifecycleStatus::Starting {
            control_available: true,
            ..
        }
        | LifecycleStatus::Failed { .. } => {}
        LifecycleStatus::Starting { ref metadata, .. } => {
            let Some(service) = &service else {
                // A directly launched pre-control daemon has no authenticated
                // peer and no native supervisor authority. Its diagnostic PID
                // must never be promoted into signal authority.
                bail!(
                    "a directly launched daemon (pid {}) is starting but its control socket is not available yet; wait briefly, then retry stop",
                    metadata.pid.unwrap_or_default(),
                )
            };
            // The configured native controller owns this exact service
            // process and its restart disposition. Its successful Down
            // transition is sufficient to cancel pre-control startup without
            // trusting a marker PID; stop returns once the supervisor reports
            // that process gone. Worker-tree settlement remains a separate
            // retained scope-recovery obligation.
            service.wait_down(opts.timeout)?;
            return Ok(StopReport {
                status: LifecycleStatus::Stopped {
                    app_root: env.config().app_root.clone(),
                    capacity: None,
                    capacity_error: None,
                },
                already_stopped: false,
                daemon_identity: None,
            });
        }
    }

    // Runtime isolationes receive the callback UDS, so privileged lifecycle
    // control must never be routed over that socket. Signal the positively
    // identified local daemon instead; SIGTERM enters the same graceful
    // shutdown coordinator as Ctrl-C.
    let (target, identity_label) = match pre_pinned_target {
        Some(pinned) => pinned,
        None => match pin_stoppable_daemon(env).await {
            Ok(pinned) => pinned,
            // A daemon that closed its control socket and then held, unable
            // to prove its own drain, cannot be pinned. Its supervisor still
            // owns the exact process: under `--force` it ends it, and the
            // marker pid is never promoted into signal authority.
            Err(error) => match &service {
                Some(service) if supervisor_force_applies(&initial, opts.force) => {
                    return force_through_supervisor(env, service, &opts, observer).await;
                }
                _ => return Err(error),
            },
        },
    };
    if let Some(service) = &service {
        // Pin first: native down may make the authenticated socket disappear.
        // Its durable intent prevents a later service restart from launching.
        service.request_down()?;
    }
    target.request_termination()?;

    let mut deadline = Instant::now() + opts.timeout;
    let mut forced = false;
    loop {
        let status = crate::status::status(env).await?;
        observe(&mut observer, &status);

        // Socket and metadata cleanup happen before Tokio's blocking worker
        // pool has necessarily stopped. Lifecycle status is therefore useful
        // progress, but only the pidfd can prove the daemon process is gone.
        if target.has_exited()? {
            let status = crate::status::status(env).await?;
            observe(&mut observer, &status);
            if failure_names_exited_target(&status, target.pid()) {
                // A daemon pinned while reporting its own startup failure
                // leaves that failure as retained testimony once it exits.
                // The pidfd proved this exact process gone, so nothing is
                // left to signal: acknowledge it as a failure seen offline.
                // A live process would still answer and refuse below.
                return acknowledge_failed_start(env).await;
            }
            if !matches!(
                status,
                LifecycleStatus::Stopped { .. } | LifecycleStatus::Stale { .. }
            ) {
                bail!(
                    "the pinned daemon exited but another node process is visible; refusing successful stop"
                );
            }
            if let Some(refusal) = restart_refusal_left_by(env, target.pid())? {
                bail!("{refusal}");
            }
            // This is daemon-exit evidence, not worker-tree settlement. Forced
            // shutdown must leave existing scope recovery obligations intact.
            return Ok(StopReport {
                status,
                already_stopped: false,
                daemon_identity: Some(identity_label.to_owned()),
            });
        }

        if Instant::now() >= deadline {
            if opts.force && !forced {
                // The daemon normally removes its socket early in graceful
                // shutdown. Escalate through the pidfd captured before SIGTERM
                // so this can neither miss the old process nor hit a replacement.
                target.force_termination()?;
                forced = true;
                // SIGKILL is definitive process authority, but a task leaving
                // uninterruptible filesystem I/O may not become pidfd-readable
                // within an arbitrary two-second grace. Reuse the caller's
                // already-bounded stop timeout for the exact pinned process;
                // this changes neither the target nor the escalation policy.
                deadline = Instant::now() + opts.timeout;
                continue;
            }
            if forced {
                bail!("daemon remained live after pidfd SIGKILL escalation");
            }
            bail!("{GRACEFUL_STOP_TIMEOUT}; try: ryeos stop --force");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Whether an unpinnable daemon is the supervisor's to end: the operator
/// asked for force, and the node reports a live-but-unusable or running
/// process rather than one already gone.
fn supervisor_force_applies(initial: &LifecycleStatus, force: bool) -> bool {
    force
        && matches!(
            initial,
            LifecycleStatus::Unresponsive { .. } | LifecycleStatus::Running { .. }
        )
}

/// End a daemon its supervisor owns when its control socket is gone, then
/// wait until the node no longer reports a live process. The result is
/// daemon-exit evidence only; worker-tree settlement stays with the next
/// start's recovery.
async fn force_through_supervisor(
    env: &LocalLifecycleEnv,
    service: &crate::supervision::InstalledService,
    opts: &StopOptions,
    mut observer: Option<&mut dyn LifecycleProgressObserver>,
) -> Result<StopReport> {
    service.force_down()?;
    // Lifecycle status stops reporting a live daemon once its socket and
    // metadata are gone, which can precede process exit; the supervisor's
    // own down report is the process evidence.
    service.wait_down(opts.timeout)?;
    let deadline = Instant::now() + opts.timeout;
    loop {
        let status = crate::status::status(env).await?;
        observe(&mut observer, &status);
        match status {
            LifecycleStatus::Running { .. }
            | LifecycleStatus::Unresponsive { .. }
            | LifecycleStatus::Starting { .. } => {}
            status => {
                return Ok(StopReport {
                    status,
                    already_stopped: false,
                    daemon_identity: None,
                });
            }
        }
        if Instant::now() >= deadline {
            bail!("daemon remained live after the supervisor's definitive termination");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// `Failed` is retained exited-process testimony. The CLI tells the operator
/// to inspect it and run `ryeos stop`; that explicit acknowledgement must make
/// the node observably stopped. Remove the non-authoritative discovery hint
/// first, then compare-and-remove only the exact failed marker. A concurrent
/// replacement marker is never removed, and any node process still visible
/// afterwards refuses the acknowledgement.
async fn acknowledge_failed_start(env: &LocalLifecycleEnv) -> Result<StopReport> {
    crate::DaemonMetadata::remove_hint(&env.config().app_root)?;
    let runtime_state_dir =
        ryeos_engine::roots::RuntimeRoot::new(env.config().app_root.clone()).state();
    crate::lifecycle_marker::acknowledge_startup_failure(&runtime_state_dir)?;
    let settled = crate::status::status(env).await?;
    if !matches!(settled, LifecycleStatus::Stopped { .. }) {
        bail!("startup failure acknowledgement did not settle the node offline");
    }
    Ok(StopReport {
        status: settled,
        already_stopped: false,
        daemon_identity: None,
    })
}

/// What the exited daemon left behind when it stopped itself with custody it
/// could not resolve: its restart refusal, written by that same process. A
/// stop that ends this way did not leave a node that can be started again, so
/// it says so, with the typed code, what the daemon names as having held it
/// and the step that clears the record. A record written by another process
/// is not this stop's to report.
fn restart_refusal_left_by(env: &LocalLifecycleEnv, target_pid: u32) -> Result<Option<String>> {
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(env.config().app_root.clone()).state();
    // A record that cannot be read is not absence: the stop says the node
    // exited, that the record is unreadable, and where to look.
    let record = crate::lifecycle_marker::read_restart_inhibition(&state_dir).map_err(|error| {
        anyhow::anyhow!(
            "the node exited but its restart record cannot be read ({error:#}); run `ryeos \
                 node doctor` to inspect it before the next `ryeos start`"
        )
    })?;
    Ok(record
        .filter(|record| record.pid == target_pid)
        .map(|record| {
            format!(
                "the node exited but left a restart refusal: {}{}; run `ryeos node doctor` to \
                 read it, then `ryeos node allow-restart` before the next `ryeos start`",
                record.reason,
                record
                    .detail
                    .as_deref()
                    .map(|detail| format!(" ({detail})"))
                    .unwrap_or_default()
            )
        }))
}

/// True only when a status observed after the pinned daemon exited is the
/// startup failure of that same process. A failure naming any other process,
/// or none, is not this stop's to acknowledge.
fn failure_names_exited_target(status: &LifecycleStatus, target_pid: u32) -> bool {
    matches!(
        status,
        LifecycleStatus::Failed { metadata, startup: _ } if metadata.pid == Some(target_pid)
    )
}

fn observe(observer: &mut Option<&mut dyn LifecycleProgressObserver>, status: &LifecycleStatus) {
    if let Some(observer) = observer.as_deref_mut() {
        observer.observe(status);
    }
}

/// Connect to the configured live control/callback socket, pin the kernel's
/// peer incarnation with a pidfd (never daemon.json or an RPC field), and have
/// the daemon prove its identity with a signed answer to a fresh challenge.
/// Signals go through the pidfd. What was proven is carried as `identity`;
/// each caller decides what it accepts.
pub(crate) struct LiveDaemonTarget {
    pid: u32,
    peer: lillux::local_ipc::AuthenticatedUnixPeer,
    identity: crate::daemon_identity::DaemonIdentity,
}

impl LiveDaemonTarget {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn identity(&self) -> &crate::daemon_identity::DaemonIdentity {
        &self.identity
    }

    /// Accept this daemon as a stop target: proven, or locked with a pinned
    /// incarnation matching the lifecycle marker. Returns the identity label
    /// the stop reports.
    fn require_stoppable(&self, env: &LocalLifecycleEnv) -> Result<&'static str> {
        let state_dir =
            ryeos_engine::roots::RuntimeRoot::new(env.config().app_root.clone()).state();
        match &self.identity {
            crate::daemon_identity::DaemonIdentity::Proven { .. } => Ok("proven"),
            crate::daemon_identity::DaemonIdentity::UnprovenLocked { .. } => {
                crate::daemon_identity::require_recorded_incarnation(&self.peer, &state_dir)?;
                Ok("unproven-locked")
            }
        }
    }

    fn request_termination(&self) -> Result<()> {
        self.peer
            .request_termination()
            .with_context(|| format!("terminate pinned ryeosd pid {}", self.pid))
    }

    fn force_termination(&self) -> Result<()> {
        self.peer
            .force_termination()
            .with_context(|| format!("force terminate pinned ryeosd pid {}", self.pid))
    }

    fn has_exited(&self) -> Result<bool> {
        self.peer.has_exited()
    }
}

/// Bound on one identity exchange with a live daemon. The exchange pins the
/// peer and carries a signed proof, so the short budget of an ordinary
/// lifecycle RPC is not its bound.
pub(crate) const IDENTITY_PROOF_TIMEOUT: Duration = Duration::from_secs(10);

/// Pin the live daemon and run the identity exchange on the same connection.
pub(crate) async fn pin_live_daemon(env: &LocalLifecycleEnv) -> Result<LiveDaemonTarget> {
    let timeout = IDENTITY_PROOF_TIMEOUT;
    let app_root = env.config().app_root.clone();
    for candidate in env.uds_candidates() {
        let app_root = app_root.clone();
        let pinned = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                let mut stream = lillux::LocalDuplexStream::connect(&candidate)?;
                let proven = crate::daemon_identity::prove_connected_daemon(
                    &mut stream,
                    &app_root,
                    timeout,
                )?;
                let pid = u32::try_from(proven.peer.pid()).context("invalid daemon peer PID")?;
                Ok::<_, anyhow::Error>(LiveDaemonTarget {
                    pid,
                    peer: proven.peer,
                    identity: proven.identity,
                })
            }),
        )
        .await
        .ok()
        .and_then(Result::ok);
        let Some(pinned) = pinned else {
            continue;
        };
        return pinned;
    }
    Err(anyhow::anyhow!(
        "cannot stop: no configured socket had a verifiable live ryeosd peer"
    ))
}

/// [`pin_live_daemon`] for a stop: refuses a daemon that is neither proven nor
/// a locked daemon matching its lifecycle marker.
async fn pin_stoppable_daemon(env: &LocalLifecycleEnv) -> Result<(LiveDaemonTarget, &'static str)> {
    let target = pin_live_daemon(env).await?;
    let label = target.require_stoppable(env)?;
    Ok((target, label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeConfig;

    fn failed_start_env(root: &std::path::Path) -> (LocalLifecycleEnv, std::path::PathBuf) {
        let config = NodeConfig {
            app_root: root.join("state"),
            bind: "127.0.0.1:7400".parse().unwrap(),
            uds_path: root.join("runtime/ryeosd.sock"),
        };
        let bundles = config.app_root.join(".ryeos/node/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        std::fs::write(
            bundles.join("core.yaml"),
            "# ryeos:signed:test\nkind: node\n",
        )
        .unwrap();
        let state = ryeos_engine::roots::RuntimeRoot::new(config.app_root.clone()).state();
        std::fs::create_dir_all(&state).unwrap();
        let started_at = crate::lifecycle_marker::record_running(
            &state,
            crate::lifecycle_marker::LaunchRoute::Direct,
        )
        .unwrap();
        crate::lifecycle_marker::record_exit(
            &state,
            "startup_failed",
            &started_at,
            Some("probe exact group leader pidfd: Operation not permitted"),
            crate::lifecycle_marker::LaunchRoute::Direct,
        );
        (LocalLifecycleEnv::from_config(config), state)
    }

    #[test]
    fn only_a_forced_stop_of_a_live_or_unusable_daemon_goes_through_the_supervisor() {
        use crate::metadata::DaemonMetadata;
        use crate::status::StaleDiagnostics;
        let root = std::path::PathBuf::from("/tmp/example");
        let unusable = LifecycleStatus::Unresponsive {
            metadata: DaemonMetadata {
                pid: Some(4242),
                bind: None,
                uds_path: None,
                started_at: None,
                version: None,
                revision: None,
                build_date: None,
                app_root: root.clone(),
            },
            diagnostics: StaleDiagnostics {
                message: "lifecycle control is live but unusable".into(),
            },
        };
        assert!(supervisor_force_applies(&unusable, true));
        assert!(!supervisor_force_applies(&unusable, false));
        let stopped = LifecycleStatus::Stopped {
            app_root: root,
            capacity: None,
            capacity_error: None,
        };
        assert!(!supervisor_force_applies(&stopped, true));
    }

    /// A fake daemon that answers `lifecycle.identity_proof` correctly but
    /// only after a delay, signing with a real node identity. The stop's
    /// identity exchange must wait for it.
    #[tokio::test]
    async fn slow_identity_proof_is_pinned_within_the_identity_bound() {
        use std::io::{Read as _, Write as _};

        let delay = Duration::from_millis(1500);
        assert!(delay > LocalLifecycleEnv::RPC_TIMEOUT);

        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path().join("state");
        let identity_dir = app_root.join(".ryeos/node/identity");
        std::fs::create_dir_all(&identity_dir).unwrap();
        let node = ryeos_node_runtime::identity::NodeIdentity::create(
            &identity_dir.join("private_key.pem"),
        )
        .unwrap();
        node.write_public_identity(&identity_dir.join("public-identity.json"))
            .unwrap();

        let socket_dir = tmp.path().join("runtime");
        std::fs::create_dir_all(&socket_dir).unwrap();
        let authority = lillux::PinnedDirectory::open(&socket_dir).unwrap().unwrap();
        authority.tighten_owner_private_directory().unwrap();
        let listener = lillux::OwnerPrivateLocalDuplexListener::bind(&authority, "slow").unwrap();
        let config = NodeConfig {
            app_root,
            bind: "127.0.0.1:7400".parse().unwrap(),
            uds_path: listener.endpoint().to_path_buf(),
        };
        let env = LocalLifecycleEnv::from_config(config);

        // The only client is this process, so its credentials are the ones
        // the kernel reports for the accepted connection.
        let own = lillux::current_process_credentials();
        let server = std::thread::spawn(move || {
            let mut stream = listener
                .accept_before(lillux::time::MonotonicDeadline::after(Duration::from_secs(
                    5,
                )))
                .unwrap()
                .unwrap();
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut frame).unwrap();
            let request: serde_json::Value = rmp_serde::from_slice(&frame).unwrap();
            assert_eq!(
                request["method"],
                crate::daemon_identity::IDENTITY_PROOF_METHOD
            );
            std::thread::sleep(delay);
            let answer = crate::daemon_identity::answer_identity_proof(
                &request["params"],
                own,
                own.pid,
                Some(&node),
                || Ok("ab".repeat(32)),
            )
            .unwrap();
            let reply = rmp_serde::to_vec_named(&serde_json::json!({
                "request_id": request["request_id"],
                "result": answer,
            }))
            .unwrap();
            stream
                .write_all(&u32::try_from(reply.len()).unwrap().to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
            stream.flush().unwrap();
        });

        let started = Instant::now();
        let target = pin_live_daemon(&env).await.unwrap();
        let elapsed = started.elapsed();
        server.join().unwrap();
        assert!(
            elapsed > LocalLifecycleEnv::RPC_TIMEOUT,
            "the exchange took {elapsed:?}, so it does not show the old bound failing"
        );
        assert_eq!(target.pid(), own.pid);
        assert!(matches!(
            target.identity(),
            crate::daemon_identity::DaemonIdentity::Proven { .. }
        ));
    }

    #[tokio::test]
    async fn a_stop_names_the_restart_refusal_its_daemon_left_and_only_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let (env, state) = failed_start_env(tmp.path());
        assert!(restart_refusal_left_by(&env, 4242).unwrap().is_none());
        crate::lifecycle_marker::inhibit_restart(
            &state,
            "native_custody_unresolved",
            Some("state tasks still live at the shutdown join: runtime.spawn_follow_child"),
        )
        .unwrap();
        let recorded = crate::lifecycle_marker::read_restart_inhibition(&state)
            .unwrap()
            .unwrap();
        let said = restart_refusal_left_by(&env, recorded.pid)
            .unwrap()
            .expect("the record of the exited daemon is reported");
        assert!(said.contains("native_custody_unresolved"), "{said}");
        assert!(said.contains("runtime.spawn_follow_child"), "{said}");
        assert!(said.contains("ryeos node allow-restart"), "{said}");
        assert!(!said.contains("STOPPED"), "{said}");
        assert!(
            restart_refusal_left_by(&env, recorded.pid.wrapping_add(1))
                .unwrap()
                .is_none(),
            "a record another process wrote is not this stop's to report"
        );
    }

    #[tokio::test]
    async fn a_stop_whose_restart_record_cannot_be_read_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let (env, state) = failed_start_env(tmp.path());
        std::fs::write(
            crate::lifecycle_marker::restart_inhibition_record(&state),
            b"{ not json",
        )
        .unwrap();
        let said = restart_refusal_left_by(&env, 4242).unwrap_err().to_string();
        assert!(said.contains("cannot be read"), "{said}");
        assert!(
            said.contains("restart inhibition record is unreadable"),
            "{said}"
        );
        assert!(said.contains("ryeos node doctor"), "{said}");
    }

    #[tokio::test]
    async fn exited_target_failure_is_acknowledged_as_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let (env, state) = failed_start_env(tmp.path());
        let failed = crate::status::status(&env).await.unwrap();
        // The retained failure names the process that recorded it; once that
        // exact process is proven gone, it is this stop's to acknowledge.
        assert!(failure_names_exited_target(&failed, std::process::id()));
        let report = acknowledge_failed_start(&env).await.unwrap();
        assert!(matches!(report.status, LifecycleStatus::Stopped { .. }));
        assert!(!report.already_stopped);
        assert!(crate::lifecycle_marker::read(&state).is_none());
    }

    #[tokio::test]
    async fn failure_of_another_process_is_never_the_exited_target() {
        let tmp = tempfile::tempdir().unwrap();
        let (env, _state) = failed_start_env(tmp.path());
        let failed = crate::status::status(&env).await.unwrap();
        let LifecycleStatus::Failed {
            metadata,
            startup: _,
        } = &failed
        else {
            panic!("expected retained startup failure, got {failed:?}")
        };
        let recorded = metadata.pid.unwrap();
        assert!(!failure_names_exited_target(
            &failed,
            recorded.wrapping_add(1)
        ));
        let stopped = LifecycleStatus::Stopped {
            app_root: env.config().app_root.clone(),
            capacity: None,
            capacity_error: None,
        };
        assert!(!failure_names_exited_target(&stopped, recorded));
    }
}
