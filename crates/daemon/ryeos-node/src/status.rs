use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::LocalLifecycleEnv;
use crate::init_check::{InitDiagnostics, InitState, init_state};
use crate::lifecycle_wire::{
    CapacityWaiting, LifecycleResponse, LifecycleWireState, ServiceWindow, StartupSnapshot,
};
use crate::metadata::DaemonMetadata;
use crate::native_capacity::CapacityAccountSummary;

/// The daemon records its running marker immediately before publishing the
/// startup control listener. Beyond this grace period, a live marker without a
/// reachable listener is a wedged/unresponsive daemon, not ordinary startup.
const MARKER_ONLY_BOOTSTRAP_GRACE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LifecycleStatus {
    NotInitialized {
        diagnostics: InitDiagnostics,
    },
    Stopped {
        app_root: PathBuf,
        /// The native-capacity account as the anchor on disk reports it:
        /// epoch, remaining allowance and recovery attempts. `None` before
        /// issuance or when the anchor could not be read.
        capacity: Option<CapacityAccountSummary>,
        /// Why `capacity` is `None` on an issued node: a torn or foreign
        /// anchor is reported here, never repaired by a status probe.
        capacity_error: Option<String>,
    },
    Running {
        metadata: DaemonMetadata,
        ready_at: String,
        startup: StartupSnapshot,
        capacity: Option<CapacityAccountSummary>,
        capacity_error: Option<String>,
        /// What remains of this incarnation before its planned rollover, as
        /// the daemon read it for this status. `None` on a node without a
        /// native service window.
        service_window: Option<ServiceWindow>,
        /// The launches held waiting for a free process scope, as the daemon
        /// read them for this status. `None` while none waits.
        capacity_waiting: Option<CapacityWaiting>,
    },
    Failed {
        metadata: DaemonMetadata,
        startup: StartupSnapshot,
    },
    Stale {
        metadata: DaemonMetadata,
        diagnostics: StaleDiagnostics,
    },
    /// Live daemon ownership is established, but no usable lifecycle response
    /// is available (timeout, malformed/incompatible wire, wrong app identity,
    /// or a marker-only bootstrap that exceeded its publication grace).
    /// Distinct from `Stale` because starting a replacement could double-run.
    Unresponsive {
        metadata: DaemonMetadata,
        diagnostics: StaleDiagnostics,
    },
    /// The daemon process is alive but has not opened external admission.
    /// When the UDS is already serving, `startup` carries current phase and
    /// progress. Marker-only discovery reports the Bootstrapping phase.
    Starting {
        metadata: DaemonMetadata,
        startup: StartupSnapshot,
        control_available: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StaleDiagnostics {
    pub message: String,
}

fn failed_marker_status(
    app_root: &std::path::Path,
    bind: Option<String>,
    uds_path: Option<PathBuf>,
    marker: crate::lifecycle_marker::LifecycleMarker,
) -> Option<LifecycleStatus> {
    let crate::lifecycle_marker::LifecycleMarker::Exited {
        reason,
        pid,
        started_at,
        exited_at,
        error,
        launch_route: _,
        latched_drain: _,
        carrier_incarnation: _,
    } = marker
    else {
        return None;
    };
    if reason != "startup_failed" {
        return None;
    }
    let detail = error.unwrap_or_else(|| "daemon exited before lifecycle control".to_owned());
    Some(LifecycleStatus::Failed {
        metadata: DaemonMetadata {
            pid: Some(pid),
            bind,
            uds_path,
            started_at: Some(started_at.clone()),
            version: None,
            revision: None,
            build_date: None,
            app_root: app_root.to_path_buf(),
        },
        startup: StartupSnapshot::failed_before_control(started_at, exited_at, detail),
    })
}

/// Recover only retained terminal startup testimony when full bootstrap
/// configuration cannot be decoded. No endpoint is inferred from defaults or
/// stale discovery metadata, so this cannot authorize launch or signalling.
pub fn retained_startup_failure(app_root: &std::path::Path) -> Option<LifecycleStatus> {
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    crate::lifecycle_marker::read(&state_dir)
        .and_then(|marker| failed_marker_status(app_root, None, None, marker))
}

/// Read-only lifecycle status probe.
///
/// Order of operations (no writes, no repairs):
///   1. Validate init-state; if not initialized, return NotInitialized.
///   2. Read `daemon.json` as a hint (may be missing).
///   3. Probe each UDS candidate (metadata hint first, configured next)
///      until one responds to `lifecycle.status` within the bounded
///      RPC timeout. Live response fields override stale metadata
///      fields.
///   4. If a UDS answers but its current lifecycle response is unusable,
///      return Unresponsive so replacement startup remains forbidden.
///   5. If no UDS answers and metadata exists, return Stale.
///   6. Otherwise return Stopped.
pub async fn status(env: &LocalLifecycleEnv) -> Result<LifecycleStatus> {
    let config = env.config();
    if let InitState::NotInitialized { diagnostics } = init_state(&config.app_root)? {
        return Ok(LifecycleStatus::NotInitialized { diagnostics });
    }

    // Read `daemon.json` once via the env's best-effort accessor; a
    // malformed file becomes "no hint" rather than fatal.
    let metadata_hint = env.read_metadata_hint();
    let candidates = env.uds_candidates_from_hint(metadata_hint.as_ref());
    let timeout = env.rpc_timeout();

    // A timeout or invalid reply still proves that something owns the live
    // socket. Classify it separately so a busy/incompatible daemon is never
    // reported as stale and replaced.
    let mut unusable_control_paths: Vec<(PathBuf, String)> = Vec::new();
    for control_path in &candidates {
        let value = match crate::control::call(control_path, "lifecycle.status", json!({}), timeout)
            .await
        {
            Ok(value) => value,
            Err(err) => {
                if err
                    .downcast_ref::<crate::control::ControlCallTimeout>()
                    .is_some()
                {
                    unusable_control_paths.push((
                        control_path.clone(),
                        format!("no answer within {timeout:?}"),
                    ));
                } else if let Some(live_error) =
                    err.downcast_ref::<crate::control::ControlLivePeerError>()
                {
                    unusable_control_paths.push((control_path.clone(), live_error.to_string()));
                } else if let Some(connect_error) =
                    err.downcast_ref::<crate::control::ControlConnectError>()
                {
                    if let Some(reason) =
                        unaddressable_control_path(control_path, connect_error.kind)
                    {
                        // No socket can be bound at this pathname, so nothing
                        // is listening there: proof of absence, like NotFound.
                        tracing::warn!("{reason}");
                    } else if !matches!(
                        connect_error.kind,
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) {
                        unusable_control_paths.push((
                            control_path.clone(),
                            format!("lifecycle ownership is uncertain because {connect_error}"),
                        ));
                    }
                }
                continue;
            }
        };

        let response: LifecycleResponse = match serde_json::from_value(value) {
            Ok(response) => response,
            Err(error) => {
                unusable_control_paths.push((
                    control_path.clone(),
                    format!(
                        "{} returned an invalid lifecycle payload: {error}",
                        control_path.display()
                    ),
                ));
                continue;
            }
        };
        if let Err(error) = response.validate() {
            unusable_control_paths.push((
                control_path.clone(),
                format!(
                    "{} returned an inconsistent lifecycle payload: {error}",
                    control_path.display()
                ),
            ));
            continue;
        }

        if response.identity.app_root != config.app_root {
            unusable_control_paths.push((
                control_path.clone(),
                format!("{} belongs to a different app root", control_path.display()),
            ));
            continue;
        }
        if response.identity.uds_path != *control_path {
            unusable_control_paths.push((
                control_path.clone(),
                format!(
                    "{} returned mismatched lifecycle UDS identity {}",
                    control_path.display(),
                    response.identity.uds_path.display()
                ),
            ));
            continue;
        }

        let metadata = DaemonMetadata {
            pid: Some(response.identity.pid),
            bind: Some(response.identity.bind.clone()),
            uds_path: Some(response.identity.uds_path.clone()),
            started_at: Some(response.identity.started_at.clone()),
            version: Some(response.identity.version.clone()),
            revision: response.identity.revision.clone(),
            build_date: response.identity.build_date.clone(),
            app_root: response.identity.app_root.clone(),
        };
        return Ok(match response.status {
            LifecycleWireState::Starting => LifecycleStatus::Starting {
                metadata,
                startup: response.startup,
                control_available: true,
            },
            LifecycleWireState::Running => {
                let (capacity, capacity_error) = capacity_report(&config.app_root);
                LifecycleStatus::Running {
                    metadata,
                    ready_at: response
                        .ready_at
                        .expect("validated running lifecycle response has ready_at"),
                    startup: response.startup,
                    capacity,
                    capacity_error,
                    service_window: response.service_window,
                    capacity_waiting: response.capacity_waiting,
                }
            }
            LifecycleWireState::Failed => LifecycleStatus::Failed {
                metadata,
                startup: response.startup,
            },
        });
    }

    // No UDS responded. Before classifying from (possibly stale) daemon.json,
    // consult the boot marker: the daemon records it before listener
    // publication. A fresh live marker with a missing/refused socket is a
    // daemon in that narrow bootstrap window; an older one is Unresponsive.
    // Reporting either "stopped" would prescribe `ryeos start` at a live
    // daemon. Any live or ownership-uncertain control path excludes marker
    // fallback; Unresponsive below carries the fail-closed remediation.
    if unusable_control_paths.is_empty() {
        let state_dir = config.app_root.join(ryeos_engine::AI_DIR).join("state");
        let marker = crate::lifecycle_marker::read(&state_dir);
        if let Some(crate::lifecycle_marker::LifecycleMarker::Running {
            identity,
            started_at,
            ..
        }) = marker.clone()
            && crate::lifecycle_marker::running_marker_not_provably_gone(&identity)
        {
            let pid = identity.target_pid;
            let marker_age = crate::lifecycle_marker::age(&state_dir).unwrap_or_default();
            let mut startup = StartupSnapshot::bootstrapping(started_at.clone());
            startup.elapsed_ms = marker_age.as_millis().try_into().unwrap_or(u64::MAX);
            startup.updated_at = lillux::time::iso8601_now();
            let metadata = DaemonMetadata {
                pid: Some(pid),
                bind: Some(config.bind.to_string()),
                uds_path: Some(config.uds_path.clone()),
                started_at: Some(started_at),
                version: None,
                revision: None,
                build_date: None,
                app_root: config.app_root.clone(),
            };
            if marker_age > MARKER_ONLY_BOOTSTRAP_GRACE {
                return Ok(LifecycleStatus::Unresponsive {
                    metadata,
                    diagnostics: StaleDiagnostics {
                        message: format!(
                            "live ryeosd pid {pid} has not published usable lifecycle control after {}ms",
                            startup.elapsed_ms
                        ),
                    },
                });
            }
            return Ok(LifecycleStatus::Starting {
                metadata,
                startup,
                control_available: false,
            });
        }
        if let Some(failed) = marker.and_then(|marker| {
            failed_marker_status(
                &config.app_root,
                Some(config.bind.to_string()),
                Some(config.uds_path.clone()),
                marker,
            )
        }) {
            return Ok(failed);
        }
    }

    if !unusable_control_paths.is_empty() {
        let live_control_path = unusable_control_paths
            .first()
            .expect("non-empty unusable control set")
            .0
            .clone();
        let mut metadata = metadata_hint.unwrap_or_else(|| DaemonMetadata {
            pid: None,
            bind: Some(config.bind.to_string()),
            uds_path: Some(live_control_path.clone()),
            started_at: None,
            version: None,
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        });
        // The path that supplied live/uncertain ownership evidence is more
        // authoritative for stop diagnostics than daemon.json's stale hint.
        metadata.uds_path = Some(live_control_path);
        let detail = unusable_control_paths
            .iter()
            .map(|(_, detail)| detail.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Ok(LifecycleStatus::Unresponsive {
            metadata,
            diagnostics: StaleDiagnostics {
                message: format!("lifecycle control is live but unusable: {detail}"),
            },
        });
    }

    match metadata_hint {
        Some(metadata) => {
            let probed: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
            Ok(LifecycleStatus::Stale {
                metadata,
                diagnostics: StaleDiagnostics {
                    message: format!(
                        "daemon metadata exists but lifecycle control did not respond at any of: {}",
                        probed.join(", ")
                    ),
                },
            })
        }
        None => {
            let (capacity, capacity_error) = capacity_report(&config.app_root);
            Ok(LifecycleStatus::Stopped {
                app_root: config.app_root.clone(),
                capacity,
                capacity_error,
            })
        }
    }
}

/// Read the capacity account for a status report. The read creates nothing
/// and repairs nothing: an unreadable anchor becomes the error text so an
/// exhausted or torn account is visible rather than silently absent.
fn capacity_report(app_root: &std::path::Path) -> (Option<CapacityAccountSummary>, Option<String>) {
    match crate::native_capacity::inspect_capacity_account(app_root) {
        Ok(capacity) => (capacity, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    }
}

/// Key/value rows describing the capacity account for a text status report.
/// The JSON report carries the summary verbatim; this is the text shape only.
pub fn capacity_status_rows(
    capacity: Option<&CapacityAccountSummary>,
    capacity_error: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    if let Some(summary) = capacity {
        let epoch = match summary.maximum_epochs {
            Some(maximum) => format!("{} of {maximum}", summary.epoch),
            None => summary.epoch.to_string(),
        };
        rows.push(("epoch", epoch));
        rows.push((
            "incarnations remaining",
            summary.incarnations_remaining.to_string(),
        ));
        rows.push((
            "recovery attempts",
            format!(
                "{} of {}",
                summary.recovery_attempts_used, summary.recovery_attempts_maximum
            ),
        ));
        rows.push(("last operation", summary.last_operation.clone()));
    }
    if let Some(error) = capacity_error {
        rows.push(("capacity", format!("unreadable: {error}")));
    }
    rows
}

/// Key/value rows describing the live service window for a text status
/// report: the time and work left before the planned rollover begins.
pub fn service_window_status_rows(window: Option<&ServiceWindow>) -> Vec<(&'static str, String)> {
    let Some(window) = window else {
        return Vec::new();
    };
    vec![(
        "service window",
        format!(
            "{} min / {} work steps until rollover (about {})",
            window.seconds_until_rollover / 60,
            window.work_steps_until_rollover,
            window.rolls_at
        ),
    )]
}

/// Key/value rows for launches held waiting for a free process scope; none
/// while nothing waits.
pub fn capacity_waiting_status_rows(
    waiting: Option<&CapacityWaiting>,
) -> Vec<(&'static str, String)> {
    let Some(waiting) = waiting else {
        return Vec::new();
    };
    vec![(
        "waiting for capacity",
        format!(
            "{} launch{} (the longest for {} s)",
            waiting.launches,
            if waiting.launches == 1 { "" } else { "es" },
            waiting.longest_wait_seconds
        ),
    )]
}

/// A connect refused with `InvalidInput` on a pathname longer than the
/// platform's Unix socket address bound names a path no daemon could ever
/// have bound. Returns the explanation to log; `None` for every other
/// connect failure, which keeps its own classification.
fn unaddressable_control_path(
    control_path: &std::path::Path,
    kind: std::io::ErrorKind,
) -> Option<String> {
    use std::os::unix::ffi::OsStrExt as _;
    if kind != std::io::ErrorKind::InvalidInput
        || lillux::local_ipc::local_endpoint_path_addressable(control_path)
    {
        return None;
    }
    Some(format!(
        "lifecycle control path {} is {} bytes but a Unix socket pathname is limited to {} \
         bytes on this platform; no listener can exist there, so the daemon is treated as \
         stopped (shorten the app root to control it)",
        control_path.display(),
        control_path.as_os_str().as_bytes().len(),
        lillux::local_ipc::max_local_endpoint_path_bytes()
    ))
}

/// True only once the daemon's lifecycle response has passed the strict
/// Running + ready validation. Starting and Failed are always false.
pub fn is_ready(status: &LifecycleStatus) -> bool {
    matches!(status, LifecycleStatus::Running { .. })
}

pub fn is_running(status: &LifecycleStatus) -> bool {
    is_ready(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeConfig;
    use crate::lifecycle_wire::StartupPhase;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn running_marker_json(identity: lillux::process_control::ExactProcessIdentity) -> String {
        serde_json::to_string(&crate::lifecycle_marker::LifecycleMarker::Running {
            schema_version: crate::lifecycle_marker::RUNNING_MARKER_SCHEMA_VERSION,
            identity,
            started_at: "2026-01-01T00:00:00Z".to_owned(),
            launch_route: None,
            pending_latched_drain: None,
            carrier_incarnation: None,
        })
        .unwrap()
    }

    fn test_config(root: &std::path::Path) -> NodeConfig {
        NodeConfig {
            app_root: root.join("state"),
            bind: "127.0.0.1:7400".parse::<SocketAddr>().unwrap(),
            uds_path: root.join("runtime/ryeosd.sock"),
        }
    }

    fn test_env(root: &std::path::Path) -> LocalLifecycleEnv {
        LocalLifecycleEnv::from_config(test_config(root))
    }

    #[test]
    fn pre_control_failure_marker_retains_attempt_and_error() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_config(tmp.path());
        let status = failed_marker_status(
            &config.app_root,
            Some(config.bind.to_string()),
            Some(config.uds_path.clone()),
            crate::lifecycle_marker::LifecycleMarker::Exited {
                reason: "startup_failed".to_owned(),
                pid: 42,
                started_at: "2026-09-10T01:02:03Z".to_owned(),
                exited_at: "2026-09-10T01:02:04Z".to_owned(),
                error: Some("failed to bind 127.0.0.1:7400".to_owned()),
                launch_route: None,
                latched_drain: None,
                carrier_incarnation: None,
            },
        )
        .expect("startup failure marker must classify");
        let LifecycleStatus::Failed { metadata, startup } = status else {
            panic!("expected failed lifecycle status")
        };
        assert_eq!(metadata.pid, Some(42));
        assert_eq!(startup.started_at, "2026-09-10T01:02:03Z");
        assert_eq!(startup.failed_at.as_deref(), Some("2026-09-10T01:02:04Z"));
        assert_eq!(
            startup.error.as_deref(),
            Some("failed to bind 127.0.0.1:7400")
        );
    }

    #[test]
    fn malformed_config_diagnostics_do_not_invent_endpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let state = ryeos_engine::roots::RuntimeRoot::new(tmp.path().to_path_buf()).state();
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
            Some("load node bootstrap configuration: invalid field"),
            crate::lifecycle_marker::LaunchRoute::Direct,
        );

        let status = retained_startup_failure(tmp.path()).expect("retained failure");
        let LifecycleStatus::Failed { metadata, startup } = status else {
            panic!("expected failed lifecycle status")
        };
        assert_eq!(metadata.app_root, tmp.path());
        assert!(metadata.bind.is_none());
        assert!(metadata.uds_path.is_none());
        assert!(startup.error.as_deref().unwrap().contains("invalid field"));
    }

    fn mark_initialized(app_root: &std::path::Path) {
        let bundles = app_root.join(".ryeos/node/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        std::fs::write(
            bundles.join("core.yaml"),
            "# ryeos:signed:test\nkind: node\n",
        )
        .unwrap();
    }

    #[tokio::test]
    async fn status_on_fresh_tempdir_does_not_create_files() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let status = status(&env).await.unwrap();
        assert!(matches!(status, LifecycleStatus::NotInitialized { .. }));
        assert!(!env.config().app_root.exists());
        assert!(!tmp.path().join("runtime").exists());
    }

    #[tokio::test]
    async fn stopped_status_without_issuance_reports_no_capacity_and_creates_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        let before: Vec<_> = walkdir(&config.app_root);
        let status = status(&env).await.unwrap();
        let LifecycleStatus::Stopped {
            app_root,
            capacity,
            capacity_error,
        } = status
        else {
            panic!("expected stopped status, got: {status:?}")
        };
        assert_eq!(app_root, config.app_root);
        assert!(
            capacity.is_none(),
            "no issuance means no account: {capacity:?}"
        );
        assert!(
            capacity_error.is_none(),
            "an un-issued root is not an error: {capacity_error:?}"
        );
        assert_eq!(
            walkdir(&config.app_root),
            before,
            "status must create no files"
        );
        assert!(!tmp.path().join("runtime").exists());
    }

    fn walkdir(root: &std::path::Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path.clone());
                }
                paths.push(path);
            }
        }
        paths.sort();
        paths
    }

    #[test]
    fn capacity_rows_name_epoch_bound_and_error() {
        let unbounded = crate::native_capacity::CapacityAccountSummary {
            epoch: 3,
            maximum_epochs: None,
            sequence: 7,
            outstanding_incarnation: false,
            recovery_attempts_used: 5,
            recovery_attempts_maximum: 32,
            remaining:
                ryeos_node_runtime::node_policy::sections::native_capacity::NativeCapacityUnits {
                    storage_bytes: 0,
                    host_control_storage_bytes: 0,
                    allocator_steps: 0,
                    connection_tickets: 0,
                    cleanup_steps: 0,
                },
            incarnations_remaining: 11,
            last_operation: "rollover_renewal".to_owned(),
            renewal:
                ryeos_node_runtime::node_policy::sections::native_capacity::NativeRenewalEnvelope {
                    at_orderly_rollover: true,
                    operator_reissue: true,
                    maximum_epochs: None,
                },
        };
        let rows = capacity_status_rows(Some(&unbounded), None);
        assert_eq!(rows[0], ("epoch", "3".to_owned()));
        assert_eq!(rows[1], ("incarnations remaining", "11".to_owned()));
        assert_eq!(rows[2], ("recovery attempts", "5 of 32".to_owned()));
        assert_eq!(rows[3], ("last operation", "rollover_renewal".to_owned()));
        assert_eq!(rows.len(), 4);

        let bounded = crate::native_capacity::CapacityAccountSummary {
            maximum_epochs: Some(8),
            ..unbounded
        };
        let rows = capacity_status_rows(Some(&bounded), None);
        assert_eq!(rows[0], ("epoch", "3 of 8".to_owned()));

        let rows = capacity_status_rows(None, Some("foreign capacity anchor"));
        assert_eq!(
            rows,
            vec![("capacity", "unreadable: foreign capacity anchor".to_owned())]
        );
    }

    #[tokio::test]
    async fn stale_daemon_metadata_without_live_control_is_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        DaemonMetadata {
            pid: Some(999_999),
            bind: Some(config.bind.to_string()),
            uds_path: Some(config.uds_path.clone()),
            started_at: Some("now".to_string()),
            version: Some("test".to_string()),
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        }
        .write(&config.app_root)
        .unwrap();

        let status = status(&env).await.unwrap();
        assert!(matches!(status, LifecycleStatus::Stale { .. }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_boot_marker_without_control_socket_is_starting_not_stopped() {
        // A daemon writes its boot marker just before it publishes the stable
        // startup control socket. Misclassifying that narrow window as Stopped
        // prescribes `ryeos start` at a live daemon.
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        let state_dir = config.app_root.join(ryeos_engine::AI_DIR).join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        // Stand in for the booting daemon with a live child whose exact
        // identity the marker records.
        let fake_ryeosd = tmp.path().join("ryeosd");
        std::fs::copy("/bin/sh", &fake_ryeosd).unwrap();
        // Two commands, so the shell cannot exec-optimize into `sleep`
        // (which would change the comm out from under the test).
        let mut daemon = std::process::Command::new(&fake_ryeosd)
            .args(["-c", "sleep 30; exit 0"])
            .spawn()
            .unwrap();
        std::fs::write(
            state_dir.join("lifecycle.json"),
            running_marker_json(
                lillux::process_control::capture_exact_process_identity(daemon.id(), None).unwrap(),
            ),
        )
        .unwrap();

        let status = status(&env).await;
        let _ = daemon.kill();
        let _ = daemon.wait();
        let LifecycleStatus::Starting { metadata, .. } = status.unwrap() else {
            panic!("live boot marker without socket should be Starting");
        };
        assert_eq!(metadata.pid, Some(daemon.id()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn old_live_boot_marker_without_control_socket_is_unresponsive() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        let state_dir = config.app_root.join(ryeos_engine::AI_DIR).join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        let fake_ryeosd = tmp.path().join("ryeosd");
        std::fs::copy("/bin/sh", &fake_ryeosd).unwrap();
        let mut daemon = std::process::Command::new(&fake_ryeosd)
            .args(["-c", "sleep 30; exit 0"])
            .spawn()
            .unwrap();
        let marker = state_dir.join("lifecycle.json");
        std::fs::write(
            &marker,
            running_marker_json(
                lillux::process_control::capture_exact_process_identity(daemon.id(), None).unwrap(),
            ),
        )
        .unwrap();
        let old = std::time::SystemTime::now()
            .checked_sub(MARKER_ONLY_BOOTSTRAP_GRACE + Duration::from_secs(1))
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&marker)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();

        let status = status(&env).await;
        let _ = daemon.kill();
        let _ = daemon.wait();
        let LifecycleStatus::Unresponsive {
            metadata,
            diagnostics,
        } = status.unwrap()
        else {
            panic!("old live marker without control must be Unresponsive");
        };
        assert_eq!(metadata.pid, Some(daemon.id()));
        assert!(diagnostics.message.contains("has not published"));
    }

    // The recycled-pid discrimination needs /proc to read birth ticks.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn boot_marker_pid_recycled_by_another_process_is_not_starting() {
        // A crash leaves a `running` marker; if the OS recycles that pid onto
        // an unrelated process, classifying it as a live daemon would block
        // `ryeos start` indefinitely. This test's own pid is alive but its
        // birth differs from the recorded incarnation.
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        let state_dir = config.app_root.join(ryeos_engine::AI_DIR).join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(state_dir.join("lifecycle.json"), {
            // Same boot and pid as this live process, different birth:
            // exactly what a recycled pid looks like.
            let mut recycled = lillux::process_control::capture_current_process_identity().unwrap();
            recycled.target_start_time_ticks += 1;
            running_marker_json(recycled)
        })
        .unwrap();

        let status = status(&env).await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Stopped { .. }),
            "recycled marker pid should not classify as Starting, got: {status:?}"
        );
    }

    #[tokio::test]
    async fn over_long_control_path_is_stopped_not_uncertain() {
        // An app root deep enough that the control socket pathname exceeds
        // the Unix socket address bound: connect refuses with InvalidInput
        // before any peer is consulted. No daemon could have bound it, so
        // this is proof of absence, not uncertain ownership.
        let tmp = tempfile::tempdir().unwrap();
        let mut root = tmp.path().to_path_buf();
        while root.as_os_str().len() <= lillux::local_ipc::max_local_endpoint_path_bytes() {
            root.push("a-deliberately-long-directory-segment");
        }
        std::fs::create_dir_all(&root).unwrap();
        let env = test_env(&root);
        let config = env.config();
        mark_initialized(&config.app_root);
        assert!(!lillux::local_ipc::local_endpoint_path_addressable(
            &config.uds_path
        ));
        let reason =
            unaddressable_control_path(&config.uds_path, std::io::ErrorKind::InvalidInput).unwrap();
        assert!(reason.contains("limited to"), "{reason}");
        assert!(
            unaddressable_control_path(&config.uds_path, std::io::ErrorKind::PermissionDenied)
                .is_none()
        );
        assert!(unaddressable_control_path(tmp.path(), std::io::ErrorKind::InvalidInput).is_none());

        let status = status(&env).await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Stopped { .. }),
            "unbindable control path should be Stopped, got: {status:?}"
        );
    }

    #[tokio::test]
    async fn boot_marker_with_dead_pid_is_stopped() {
        // A crashed daemon leaves a `running` marker behind; a dead marker
        // pid must NOT read as Starting — `ryeos start` is the right
        // remediation there.
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        let state_dir = config.app_root.join(ryeos_engine::AI_DIR).join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            state_dir.join("lifecycle.json"),
            running_marker_json(lillux::process_control::ExactProcessIdentity {
                boot_id: "00000000-dead-beef-0000-000000000000".to_owned(),
                target_pid: u32::MAX - 1,
                target_start_time_ticks: 5,
                group_leader_pid: u32::MAX - 1,
                group_leader_start_time_ticks: 5,
                pid_namespace: lillux::current_pid_namespace().unwrap(),
                group_basis: Default::default(),
            }),
        )
        .unwrap();

        let status = status(&env).await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Stopped { .. }),
            "dead marker pid should be Stopped, got: {status:?}"
        );
    }

    #[tokio::test]
    async fn accepted_but_silent_control_socket_is_unresponsive_not_stale() {
        // A listener that accepts the probe but never answers is a busy live
        // daemon; misclassifying it as Stale prescribes `ryeos start` — the
        // wrong remediation (it would double-run).
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        DaemonMetadata {
            pid: Some(4242),
            bind: Some(config.bind.to_string()),
            uds_path: Some(config.uds_path.clone()),
            started_at: Some("now".to_string()),
            version: Some("test".to_string()),
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        }
        .write(&config.app_root)
        .unwrap();

        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            std::future::pending::<()>().await;
        });

        let status = status(&env).await.unwrap();
        server.abort();
        assert!(
            matches!(status, LifecycleStatus::Unresponsive { .. }),
            "accepted-but-silent socket should be Unresponsive, got: {status:?}"
        );
    }

    #[tokio::test]
    async fn connected_peer_that_closes_mid_rpc_is_unresponsive_not_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();

        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            // Drop the connected stream without returning an RPC frame.
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Unresponsive { .. }),
            "a connected peer with an unusable RPC exchange must block replacement: {status:?}"
        );
    }

    #[tokio::test]
    async fn running_status_rows_show_the_service_window() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let uds_path = config.uds_path.clone();
        let app_root = config.app_root.clone();
        let window = ServiceWindow {
            seconds_until_rollover: 4_380,
            work_steps_until_rollover: 61_000_000,
            rolls_at: "2026-07-14T01:13:00Z".into(),
        };
        let served = window.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let mut response = ready_wire_result(1234, app_root, uds_path, "now", "test");
            response["result"]["service_window"] = serde_json::to_value(&served).unwrap();
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Running { service_window, .. } = &status else {
            panic!("expected running")
        };
        assert_eq!(service_window.as_ref(), Some(&window));
        assert_eq!(
            service_window_status_rows(service_window.as_ref()),
            vec![(
                "service window",
                "73 min / 61000000 work steps until rollover (about 2026-07-14T01:13:00Z)"
                    .to_owned()
            )]
        );
        assert!(service_window_status_rows(None).is_empty());
        assert!(capacity_waiting_status_rows(None).is_empty());
        assert_eq!(
            capacity_waiting_status_rows(Some(&CapacityWaiting {
                launches: 2,
                longest_wait_seconds: 41
            })),
            [(
                "waiting for capacity",
                "2 launches (the longest for 41 s)".to_owned()
            )]
        );
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(
            json["Running"]["service_window"]["seconds_until_rollover"],
            4_380
        );
    }

    #[tokio::test]
    async fn live_control_without_daemon_json_is_running() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let uds_path = config.uds_path.clone();
        let app_root = config.app_root.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let response = ready_wire_result(1234, app_root, uds_path, "now", "test");
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Running { metadata, .. } = status else {
            panic!("expected running")
        };
        assert_eq!(metadata.pid, Some(1234));
        assert!(!DaemonMetadata::path(&config.app_root).exists());
    }

    #[tokio::test]
    async fn live_starting_response_preserves_phase_and_does_not_report_running() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let response = starting_wire_result(
            1234,
            config.app_root.clone(),
            config.uds_path.clone(),
            "2026-07-14T00:00:00Z",
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Starting {
            metadata, startup, ..
        } = status
        else {
            panic!("expected starting")
        };
        assert_eq!(metadata.pid, Some(1234));
        assert_eq!(startup.phase, StartupPhase::OpeningProjection);
        assert!(!is_ready(&LifecycleStatus::Starting {
            metadata,
            startup,
            control_available: true,
        }));
    }

    #[tokio::test]
    async fn live_failed_response_surfaces_concrete_startup_error() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let response = failed_wire_result(
            1234,
            config.app_root.clone(),
            config.uds_path.clone(),
            "2026-07-14T00:00:00Z",
            "projection checksum mismatch",
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Failed { startup, .. } = status else {
            panic!("expected failed")
        };
        assert_eq!(startup.phase, StartupPhase::Failed);
        assert_eq!(
            startup.error.as_deref(),
            Some("projection checksum mismatch")
        );
        assert!(startup.failed_at.is_some());
    }

    #[tokio::test]
    async fn status_uses_daemon_metadata_uds_path_as_liveness_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        let hinted_uds_path = tmp.path().join("hinted/ryeosd.sock");
        std::fs::create_dir_all(hinted_uds_path.parent().unwrap()).unwrap();
        DaemonMetadata {
            pid: Some(5678),
            bind: Some(config.bind.to_string()),
            uds_path: Some(hinted_uds_path.clone()),
            started_at: Some("metadata".to_string()),
            version: Some("metadata".to_string()),
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        }
        .write(&config.app_root)
        .unwrap();

        let listener = tokio::net::UnixListener::bind(&hinted_uds_path).unwrap();
        let app_root = config.app_root.clone();
        let live_uds_path = hinted_uds_path.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let response = ready_wire_result(5678, app_root, live_uds_path, "metadata", "metadata");
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Running { metadata, .. } = status else {
            panic!("expected running")
        };
        assert_eq!(metadata.pid, Some(5678));
        assert_eq!(metadata.uds_path, Some(hinted_uds_path));
    }

    #[tokio::test]
    async fn live_response_overrides_stale_metadata_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        DaemonMetadata {
            pid: Some(1),
            bind: Some("0.0.0.0:1".to_string()),
            uds_path: Some(config.uds_path.clone()),
            started_at: Some("stale".to_string()),
            version: Some("stale".to_string()),
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        }
        .write(&config.app_root)
        .unwrap();

        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let app_root = config.app_root.clone();
        let uds_path = config.uds_path.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let response = ready_wire_result(9999, app_root, uds_path, "live", "live");
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Running { metadata, .. } = status else {
            panic!("expected running")
        };
        assert_eq!(metadata.pid, Some(9999), "live pid wins over stale");
        assert_eq!(
            metadata.bind.as_deref(),
            Some("127.0.0.1:7400"),
            "live bind wins"
        );
        assert_eq!(metadata.started_at.as_deref(), Some("live"));
        assert_eq!(metadata.version.as_deref(), Some("live"));
    }

    #[tokio::test]
    async fn incompatible_live_status_blocks_replacement_start() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        DaemonMetadata {
            pid: Some(42),
            bind: Some(config.bind.to_string()),
            uds_path: Some(config.uds_path.clone()),
            started_at: Some("hint".to_string()),
            version: Some("hint".to_string()),
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        }
        .write(&config.app_root)
        .unwrap();

        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            // Successful RPC with an incompatible lifecycle wire still proves
            // a live owner of the socket. It must block replacement startup.
            let response = serde_json::json!({
                "request_id": 1u64,
                "result": { "status": "draining", "pid": 9999u64 }
            });
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Unresponsive { .. }),
            "incompatible live response should be Unresponsive, got: {status:?}"
        );
    }

    #[tokio::test]
    async fn oversized_live_status_frame_blocks_replacement_without_reading_its_body() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();

        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let oversized = crate::LIFECYCLE_FRAME_MAX_BYTES + 1;
            stream.write_all(&oversized.to_be_bytes()).await.unwrap();
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Unresponsive { diagnostics, .. } = status else {
            panic!("oversized live frame must block replacement: {status:?}")
        };
        assert!(diagnostics.message.contains("frame too large"));
    }

    #[tokio::test]
    async fn live_control_for_different_app_root_blocks_replacement_start() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let other_app_root = tmp.path().join("other-state");
        let uds_path = config.uds_path.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let response = ready_wire_result(9999, other_app_root, uds_path, "now", "test");
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Unresponsive { .. }),
            "a live conflicting socket should be Unresponsive, got: {status:?}"
        );
    }

    #[tokio::test]
    async fn mismatched_live_uds_identity_blocks_replacement_start() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        std::fs::create_dir_all(config.uds_path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(&config.uds_path).unwrap();
        let app_root = config.app_root.clone();
        let advertised_uds = tmp.path().join("different/ryeosd.sock");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_frame(&mut stream).await;
            let response = ready_wire_result(9999, app_root, advertised_uds, "now", "test");
            let encoded = rmp_serde::to_vec_named(&response).unwrap();
            write_frame(&mut stream, &encoded).await;
        });

        let status = status(&env).await.unwrap();
        server.await.unwrap();
        let LifecycleStatus::Unresponsive {
            metadata,
            diagnostics,
        } = status
        else {
            panic!("a mismatched live UDS identity must block replacement: {status:?}")
        };
        assert_eq!(metadata.uds_path, Some(config.uds_path.clone()));
        assert!(
            diagnostics
                .message
                .contains("mismatched lifecycle UDS identity")
        );
    }

    #[tokio::test]
    async fn malformed_daemon_json_does_not_fail_status() {
        let tmp = tempfile::tempdir().unwrap();
        let env = test_env(tmp.path());
        let config = env.config();
        mark_initialized(&config.app_root);
        // Plant a daemon.json that is valid file but invalid JSON.
        std::fs::write(
            DaemonMetadata::path(&config.app_root),
            "{ this is : not json",
        )
        .unwrap();

        // status must NOT propagate the parse error; with no live daemon
        // and an unreadable hint, it should report Stopped.
        let status = status(&env).await.unwrap();
        assert!(
            matches!(status, LifecycleStatus::Stopped { .. }),
            "malformed daemon.json should be treated as no hint, got: {status:?}"
        );
    }

    async fn read_frame(stream: &mut tokio::net::UnixStream) -> Vec<u8> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        payload
    }

    fn ready_wire_result(
        pid: u32,
        app_root: PathBuf,
        uds_path: PathBuf,
        started_at: &str,
        version: &str,
    ) -> serde_json::Value {
        let identity = crate::LifecycleIdentity {
            pid,
            bind: "127.0.0.1:7400".into(),
            uds_path,
            app_root,
            started_at: started_at.into(),
            version: version.into(),
            revision: None,
            build_date: None,
        };
        let response = crate::LifecycleResponse::running(
            identity,
            "2026-07-14T00:00:01Z",
            StartupSnapshot::bootstrapping(started_at),
        );
        serde_json::json!({ "request_id": 1u64, "result": response })
    }

    fn starting_wire_result(
        pid: u32,
        app_root: PathBuf,
        uds_path: PathBuf,
        started_at: &str,
    ) -> serde_json::Value {
        let identity = crate::LifecycleIdentity {
            pid,
            bind: "127.0.0.1:7400".into(),
            uds_path,
            app_root,
            started_at: started_at.into(),
            version: "test".into(),
            revision: None,
            build_date: None,
        };
        let mut startup = StartupSnapshot::bootstrapping(started_at);
        startup.sequence = 1;
        startup.phase = StartupPhase::OpeningProjection;
        startup.updated_at = "2026-07-14T00:00:01Z".into();
        startup.phase_started_at = startup.updated_at.clone();
        serde_json::json!({
            "request_id": 1u64,
            "result": crate::LifecycleResponse::starting(identity, startup),
        })
    }

    fn failed_wire_result(
        pid: u32,
        app_root: PathBuf,
        uds_path: PathBuf,
        started_at: &str,
        error: &str,
    ) -> serde_json::Value {
        let starting = starting_wire_result(pid, app_root, uds_path, started_at);
        let response: crate::LifecycleResponse =
            serde_json::from_value(starting["result"].clone()).unwrap();
        let response = crate::LifecycleResponse::failed(
            response.identity,
            "2026-07-14T00:00:02Z",
            error,
            response.startup,
        );
        serde_json::json!({ "request_id": 1u64, "result": response })
    }

    async fn write_frame(stream: &mut tokio::net::UnixStream, payload: &[u8]) {
        let len = payload.len() as u32;
        stream.write_all(&len.to_be_bytes()).await.unwrap();
        stream.write_all(payload).await.unwrap();
    }
}
