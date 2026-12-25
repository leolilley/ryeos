//! The documented commands, run against a harness node as an application runs
//! them.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ryeosd::test_support::{self as common, DaemonHarness};

/// One `ryeos` command against the harness's node, as an application runs it.
pub async fn ryeos(daemon: &DaemonHarness, args: &[&str]) -> Result<std::process::Output> {
    let mut command = tokio::process::Command::new(common::ryeos_binary());
    command
        .args(args)
        .env("RYEOS_APP_ROOT", &daemon.state_path)
        .env("HOME", daemon.user_space.path())
        .stdin(std::process::Stdio::null());
    command.output().await.context("run ryeos")
}

/// The documented readiness read: `ryeos node status --json` reporting
/// `running`. A node that is not up makes the command fail, which reads as not
/// ready.
pub async fn is_ready(daemon: &DaemonHarness) -> Result<bool> {
    let app_root = daemon.state_path.to_string_lossy().into_owned();
    let output = ryeos(
        daemon,
        &["node", "status", "--json", "--app-root", &app_root],
    )
    .await?;
    Ok(output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .to_ascii_lowercase()
            .contains("running"))
}

pub async fn wait_ready(daemon: &DaemonHarness, what: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !is_ready(daemon).await? {
        anyhow::ensure!(
            Instant::now() < deadline,
            "{what}: the node never reported running"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

/// Stops a node the test started with `ryeos start` if the test ends first, so
/// no daemon outlives it.
pub struct StopOnDrop {
    pub app_root: std::path::PathBuf,
    pub home: std::path::PathBuf,
}

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        let _ = std::process::Command::new(common::ryeos_binary())
            .args(["stop", "--force", "--timeout-secs", "20", "--app-root"])
            .arg(&self.app_root)
            .env("RYEOS_APP_ROOT", &self.app_root)
            .env("HOME", &self.home)
            .stdin(std::process::Stdio::null())
            .output();
    }
}

/// Throwaway proof: `ryeos start` with the harness's endpoints. When it is
/// refused for unresolved native custody, record the refusal, run
/// `ryeos node allow-restart`, and start again; the caller's own asserts then
/// show whether the run, its record and the node's state are intact.
pub async fn start_recovering(
    daemon: &DaemonHarness,
    app_root: &str,
    bind: &str,
    uds: &str,
) -> Result<std::process::Output> {
    let args = [
        "start",
        "--app-root",
        app_root,
        "--bind",
        bind,
        "--uds-path",
        uds,
    ];
    let first = ryeos(daemon, &args).await?;
    if first.status.success() {
        eprintln!("PROOF start accepted first time");
        return Ok(first);
    }
    let said = String::from_utf8_lossy(&first.stderr).into_owned();
    if !said.contains("native_custody_unresolved") {
        return Ok(first);
    }
    eprintln!("PROOF start refused with native_custody_unresolved");
    let allowed = ryeos(daemon, &["node", "allow-restart", "--app-root", app_root]).await?;
    eprintln!(
        "PROOF allow-restart exit={:?} stdout={} stderr={}",
        allowed.status.code(),
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr)
    );
    let second = ryeos(daemon, &args).await?;
    eprintln!(
        "PROOF start after allow-restart exit={:?} stderr={}",
        second.status.code(),
        String::from_utf8_lossy(&second.stderr)
    );
    let doctor = ryeos(daemon, &["node", "doctor", "--app-root", app_root]).await?;
    eprintln!(
        "PROOF node doctor after: {}{}",
        String::from_utf8_lossy(&doctor.stdout),
        String::from_utf8_lossy(&doctor.stderr)
    );
    Ok(second)
}
