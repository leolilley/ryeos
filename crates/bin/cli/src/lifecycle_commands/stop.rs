//! `ryeos stop`: stop the local node runtime.

use super::*;

// ── ryeos stop ──────────────────────────────────────────────────────

#[derive(Parser, Debug)]
// Help comes from the command item, so clap renders none of its own.
#[command(name = "ryeos stop", no_binary_name = true, disable_help_flag = true)]
pub(super) struct StopArgs {
    /// App root (parent of `.ryeos/`). Defaults to XDG data dir / ryeos.
    #[arg(long)]
    pub(super) app_root: Option<PathBuf>,

    /// Fall back to signaling the confirmed live ryeosd process if graceful shutdown times out.
    #[arg(long)]
    pub(super) force: bool,

    /// How long to wait for the node to stop, in seconds; more than 0. The
    /// stop command item gives it when the command does not.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub(super) timeout_secs: Option<u64>,
}

pub(crate) async fn run_stop_command(argv: &[String], console: &crate::tty::Console) -> Result<()> {
    let Some(args) = parse_or_render_help::<StopArgs>(argv, console)? else {
        return Ok(());
    };
    let secs = args
        .timeout_secs
        .context("a stop needs its wait: --timeout-secs, or the stop item's timeout_secs")?;
    let options = StopOptions {
        force: args.force,
        timeout: std::time::Duration::from_secs(secs),
    };
    let mut progress = crate::tty::LifecycleProgress::new(
        crate::tty::LifecycleProgressAction::Shutdown,
        console.capabilities(),
    );
    let app_root = LocalLifecycleEnv::selected_app_root(args.app_root)?;
    let report = match LocalLifecycleEnv::load(Some(app_root.clone())) {
        Ok(env) => {
            let controller = LifecycleController::from_env(env);
            match progress.as_mut() {
                Some(progress) => controller.stop_with_progress(options, progress).await,
                None => controller.stop(options).await,
            }
        }
        Err(config_error) => {
            ryeos_node::stop::stop_supervised_with_invalid_config(&app_root, options.timeout)
                .await
                .with_context(|| {
                    format!(
                        "node bootstrap configuration is invalid ({config_error:#}); supervised inhibition failed"
                    )
                })
        }
    }
    .context("ryeos stop failed")?;
    if let Some(progress) = progress {
        progress.finish_stop(&report)?;
        return Ok(());
    }
    if report.already_stopped {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "ALREADY STOPPED");
        console.status(&status)?;
    } else {
        let status = crate::tty::StatusBanner::new(crate::tty::Tone::Good, "STOPPED");
        console.status(&status)?;
    }
    render_lifecycle_status(console, &report.status)?;
    Ok(())
}
