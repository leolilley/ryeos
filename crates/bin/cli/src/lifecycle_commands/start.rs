//! `ryeos start`: bring the local node runtime online.

use super::*;

#[derive(Parser, Debug)]
// Help comes from the command item, so clap renders none of its own.
#[command(name = "ryeos start", no_binary_name = true, disable_help_flag = true)]
pub(super) struct StartArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    pub(super) app_root: Option<PathBuf>,

    /// Persist this TCP endpoint if the node is stopped, then start it.
    #[arg(long)]
    pub(super) bind: Option<SocketAddr>,

    /// Persist this local lifecycle endpoint if the node is stopped, then start it.
    #[arg(long)]
    pub(super) uds_path: Option<PathBuf>,
}

/// Apply the signed offline operations waiting for a node, before this start
/// asks whether the node is inhibited.
///
/// `ryeos start` refuses an inhibited node before it spawns `ryeosd` (a
/// supervisor would otherwise relaunch the refusing daemon in a tight loop),
/// so a request that clears the inhibition would never reach the application
/// the daemon runs at the top of its own startup. Starts driven by a
/// supervisor or an entrypoint spawn `ryeosd` directly and apply there; this
/// is the same application, run in process, so both routes behave alike. A
/// running node holds the state lock, which skips it quietly, and nothing
/// here can stop the start: an error is reported and the start goes on to its
/// own checks.
pub(super) fn apply_offline_operations_before_start(
    app_root: Option<PathBuf>,
    console: &crate::tty::Console,
) {
    let Ok(config) = ryeos_node::NodeConfig::load_local(app_root) else {
        return;
    };
    if let Err(error) = ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&config.app_root) {
        let _ = console.warning(&crate::tty::Diagnostic::warning(
            format!("offline-operations: not applied: {error:#}"),
            "wait for the upgrade to finish, then run `ryeos start` again; the queued \
             operations apply then",
        ));
        return;
    }
    let options = ryeos_node::offline_operation::ApplyOptions {
        lock_timeout: std::time::Duration::from_millis(200),
        ..Default::default()
    };
    let host = crate::offline_apply::CliHost::new();
    match ryeos_node::offline_operation::apply_with_options(&config.app_root, &host, &options) {
        Ok(report) if report.skipped.is_some() => {}
        Ok(report) => {
            for line in report.log_lines() {
                if !line.starts_with("offline-operations: fact ") {
                    let _ = console.info(&crate::tty::Diagnostic::info(line));
                }
            }
        }
        Err(error) => {
            let _ = console.warning(&crate::tty::Diagnostic::warning(
                format!("offline-operations: not applied: {error:#}"),
                "the start goes ahead and the operations stay queued for the next one; run \
                 `ryeos node doctor` if this repeats",
            ));
        }
    }
}

/// The refusals `ryeos start` gives before it launches a node: a half-applied
/// upgrade, and a node that needs the upgrade. Read-only, so a command that
/// would stop a node and then start it can ask first, instead of taking down a
/// node the start will refuse.
pub(crate) async fn refuse_start_if_blocked(
    app_root: Option<PathBuf>,
    console: &crate::tty::Console,
) -> Result<()> {
    let config = ryeos_node::NodeConfig::load_local(app_root.clone())?;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&config.app_root)?;
    let env = LocalLifecycleEnv::load(app_root)?;
    if let Some(refusal) = crate::node_upgrade::upgrade_required(&env).await? {
        return Err(crate::node_upgrade::report_refusal(console, &refusal));
    }
    Ok(())
}

pub(crate) async fn run_start_command(
    argv: &[String],
    console: &crate::tty::Console,
) -> Result<()> {
    let Some(args) = parse_or_render_help::<StartArgs>(argv, console)? else {
        return Ok(());
    };
    // A half-applied upgrade leaves the node between its steps: no start.
    let config = ryeos_node::NodeConfig::load_local(args.app_root.clone())?;
    ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(&config.app_root)?;
    // Operator-signed requests queued for start apply first: one of them may
    // be the cure for what the check below would find.
    apply_offline_operations_before_start(args.app_root.clone(), console);
    let next = next_after_start(args.app_root.as_deref());
    let env = LocalLifecycleEnv::load(args.app_root.clone())?;
    // The same read-only check as `ryeos node upgrade --dry-run`, before the
    // daemon launches: a node that needs the upgrade is refused once, with the
    // one cure, instead of failing later on whichever stale piece the daemon
    // meets first.
    if let Some(refusal) = crate::node_upgrade::upgrade_required(&env).await? {
        return Err(crate::node_upgrade::report_refusal(console, &refusal));
    }
    require_host_service_adapter_for_node(&env.config().app_root)?;
    let controller = LifecycleController::from_env(env);
    let endpoints = ryeos_node::StartEndpointConfiguration {
        bind: args.bind,
        uds_path: args.uds_path,
    };
    let mut progress = crate::tty::LifecycleProgress::new(
        crate::tty::LifecycleProgressAction::Boot,
        console.capabilities(),
    );
    let report = match progress.as_mut() {
        Some(progress) => {
            controller
                .start_with_endpoint_configuration(endpoints, Some(progress))
                .await
        }
        None => {
            controller
                .start_with_endpoint_configuration(endpoints, None)
                .await
        }
    }
    .context("ryeos start failed")?;
    warn_if_last_capacity_incarnation(console, &report)?;
    if let Some(progress) = progress {
        progress.finish_start(&report)?;
        warn_if_stale_daemon(console, &report.status)?;
        console.text(&next)?;
        return Ok(());
    }
    if report.already_running {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "RUNNING");
        console.status(&status)?;
        warn_if_stale_daemon(console, &report.status)?;
    } else {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "STARTED");
        console.status(&status)?;
    }
    render_lifecycle_status(console, &report.status)?;
    console.text(&next)?;
    Ok(())
}

/// Warn when this start launched the node on its epoch's last native-capacity
/// incarnation: the next start is refused until the operator re-issues.
pub(super) fn warn_if_last_capacity_incarnation(
    console: &crate::tty::Console,
    report: &ryeos_node::StartReport,
) -> Result<()> {
    if report.already_running {
        return Ok(());
    }
    let LifecycleStatus::Running {
        capacity: Some(capacity),
        ..
    } = &report.status
    else {
        return Ok(());
    };
    if capacity.incarnations_remaining != 0 {
        return Ok(());
    }
    let diagnostic = crate::tty::Diagnostic::warning(
        format!(
            "this start used the last native capacity incarnation of epoch {}",
            capacity.epoch
        ),
        "the next start is refused with native_capacity_exhausted; run `ryeos node capacity reissue --reason \"...\"` first",
    );
    console.warning(&diagnostic)?;
    Ok(())
}

/// When `ryeos start` finds a daemon already running, warn loudly if that daemon
/// is an older build than the installed `ryeosd` — the classic footgun where an
/// install replaced the daemon binary on disk but did not cycle the running
/// process, so it keeps holding the state lock and serving stale behavior.
///
/// The querying `ryeos` binary is deliberately not used as a proxy for the
/// installed daemon. Incremental builds and package staging can legitimately
/// relink the CLI and daemon at different revisions even when the on-disk and
/// running daemon artifacts are identical.
///
/// Two independent signals, either of which fires the warning:
///   1. the daemon recorded a different VCS revision (or none — a build from
///      before revisions were tracked is necessarily older);
///   2. the on-disk `ryeosd` is newer than the daemon's own metadata file, which
///      it writes once at startup — i.e. the binary was installed after the
///      daemon started. This catches a rebuild at the same commit, which the
///      revision check alone cannot see.
pub(super) fn warn_if_stale_daemon(
    console: &crate::tty::Console,
    status: &LifecycleStatus,
) -> Result<()> {
    let LifecycleStatus::Running { metadata, .. } = status else {
        return Ok(());
    };
    let installed_revision = installed_ryeosd_revision();

    let revision_skew =
        is_revision_skew(metadata.revision.as_deref(), installed_revision.as_deref());
    let binary_is_newer = ryeosd_installed_after_daemon_started(metadata);

    if !revision_skew && !binary_is_newer {
        return Ok(());
    }
    let mut diagnostic = crate::tty::Diagnostic::warning(
        "the running daemon does not match the installed daemon binary",
        "run `ryeos stop && ryeos start`",
    );
    diagnostic.context = vec![
        format!(
            "running revision {}",
            metadata.revision.as_deref().unwrap_or("unknown")
        ),
        format!(
            "installed daemon revision {}",
            installed_revision.as_deref().unwrap_or("unknown")
        ),
        "newly installed changes do not take effect while the old daemon holds the state lock"
            .to_string(),
    ];
    console.warning(&diagnostic)?;
    Ok(())
}

/// Whether the running daemon's recorded revision differs from the installed
/// daemon artifact. If the installed artifact cannot report a revision, the
/// revision signal is unavailable and the independent mtime signal remains.
pub(super) fn is_revision_skew(recorded: Option<&str>, installed: Option<&str>) -> bool {
    match installed.filter(|revision| *revision != "unknown") {
        Some(installed) => recorded != Some(installed),
        None => false,
    }
}

/// Read build provenance from the installed `ryeosd` sibling without opening
/// node state. `ryeosd build-info` exits before configuration or state loading.
/// Any failure leaves revision comparison unavailable; lifecycle diagnostics
/// remain best-effort and still retain the independent binary-mtime signal.
pub(super) fn installed_ryeosd_revision() -> Option<String> {
    let ryeosd = sibling_ryeosd_path()?;
    // Through Lillux's process creation, so a lock this process holds or
    // re-takes on another thread is never copied into an unbarriered fork.
    let result = lillux::run(lillux::SubprocessRequest {
        cmd: ryeosd.to_str()?.to_owned(),
        argv0: None,
        args: vec!["build-info".to_owned(), "--revision".to_owned()],
        cwd: None,
        envs: Vec::new(),
        stdin_data: None,
        timeout: INSTALLED_REVISION_TIMEOUT_SECONDS,
        limits: Some(lillux::SubprocessLimits {
            max_stdout_bytes: Some(INSTALLED_REVISION_OUTPUT_BYTES),
            max_stderr_bytes: Some(INSTALLED_REVISION_OUTPUT_BYTES),
            ..lillux::SubprocessLimits::default()
        }),
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    });
    if !result.success {
        return None;
    }
    parse_installed_revision(result.stdout.as_bytes())
}

/// How long the installed daemon binary may take to print its revision.
pub(super) const INSTALLED_REVISION_TIMEOUT_SECONDS: f64 = 10.0;
/// The most output read from that call; a revision is far shorter.
pub(super) const INSTALLED_REVISION_OUTPUT_BYTES: u64 = 4096;

pub(super) fn parse_installed_revision(stdout: &[u8]) -> Option<String> {
    const MAX_REVISION_BYTES: usize = 128;
    if stdout.len() > MAX_REVISION_BYTES {
        return None;
    }
    let revision = std::str::from_utf8(stdout).ok()?.trim();
    if revision.is_empty()
        || revision == "unknown"
        || !revision.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(revision.to_string())
}

pub(super) fn sibling_ryeosd_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|directory| directory.join("ryeosd"))
        .filter(|path| path.is_file())
}

/// True when the on-disk `ryeosd` (sibling of this `ryeos` binary) has a newer
/// mtime than the daemon's `daemon.json`, which is written once when the daemon
/// starts. Any failure to resolve either path or its mtime returns false — a
/// best-effort diagnostic must never block or mislead `start`.
pub(super) fn ryeosd_installed_after_daemon_started(metadata: &ryeos_node::DaemonMetadata) -> bool {
    let Some(ryeosd) = sibling_ryeosd_path() else {
        return false;
    };
    let daemon_json = ryeos_node::DaemonMetadata::path(&metadata.app_root);
    let mtime = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    match (mtime(&ryeosd), mtime(&daemon_json)) {
        (Some(binary), Some(started)) => binary > started,
        _ => false,
    }
}
