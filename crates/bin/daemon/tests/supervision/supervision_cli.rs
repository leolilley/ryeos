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
