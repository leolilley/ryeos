//! A node killed between a pending-transition file's move to its quarantine
//! name and the unlink of that quarantine, end to end: the daemon is parked at
//! the removal boundary of a real launch's transition acknowledgement, killed,
//! and the leftover is read before anything settles it. The settlement that
//! node start performs is then shown on a copy of the directory (the original
//! name is absent, so the leftover is renamed back, not removed), and the real
//! node starts again and leaves no quarantine leftover behind.
//!
//! It needs a daemon built with `crash-qualification-test-support`; the crash
//! qualification runs it as its own phase.
#![cfg(all(unix, feature = "crash-qualification-test-support"))]

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use common::DaemonHarness;

const BOUNDARY: &str = ryeos_app::env_contract::PENDING_REMOVAL_CUT_BOUNDARY;

fn pending_dir(h: &DaemonHarness) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone())
        .state()
        .join("recovery")
        .join("thread-projection")
        .join("pending")
}

/// Every entry name in `dir`, sorted.
fn entries(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// The launch request, sent on its own task: the daemon parks inside it.
fn start_launch(h: &DaemonHarness) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    let url = format!("http://{}/execute/launch", h.bind);
    let body = serde_json::json!({
        "item_ref": "tool:ryeos/core/identity/public_key",
        "launch_id": "L-0123456789abcdef0123456789abc163",
        "ref_bindings": {},
        "project_path": null,
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Accepted,
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("serialize launch request");
    let headers = ryeosd::test_support::build_signed_headers_for_bytes(
        h.user_key.as_ref().expect("operator key"),
        h.node_key.as_ref().expect("node key"),
        "POST",
        "/execute/launch",
        &bytes,
    );
    tokio::spawn(async move {
        let mut request = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(bytes);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        Ok((status, response.text().await.unwrap_or_default()))
    })
}

/// Wait for the daemon's announcement of the cut; returns the pending file
/// name it parked on.
async fn wait_for_cut(
    h: &mut DaemonHarness,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) -> Result<String> {
    let marker = format!(
        "{}pending_removal:{BOUNDARY}:",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut seen = String::new();
    loop {
        seen.push_str(&h.drain_stderr_nonblocking().await);
        if let Some(line) = seen.lines().find(|line| line.contains(&marker)) {
            let name = line.split(&marker).nth(1).unwrap_or_default().trim();
            return Ok(name.to_owned());
        }
        if Instant::now() >= deadline {
            let answer = if request.is_finished() {
                format!("{:?}", request.await)
            } else {
                "still waiting".to_owned()
            };
            anyhow::bail!(
                "daemon did not reach the pending removal cut within 120s; the request: {answer}\nstderr:\n{seen}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        std::fs::copy(entry.path(), to.join(entry.file_name()))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kill_between_the_quarantine_move_and_its_unlink_is_settled_at_the_next_start()
-> Result<()> {
    let (mut h, _fixture) = DaemonHarness::start_fast_with(
        |_, _, _| Ok(()),
        |command| {
            command.env(
                ryeos_app::env_contract::PENDING_REMOVAL_TEST_CUT_ENV,
                BOUNDARY,
            );
        },
    )
    .await?;
    let mut request = start_launch(&h);
    let original = wait_for_cut(&mut h, &mut request).await?;
    h.kill_daemon().await.context("kill the node at the cut")?;
    request.abort();

    // After the kill and before anything settles it: the leftover is there and
    // the original name is not.
    let pending = pending_dir(&h);
    let names = entries(&pending)?;
    let leftovers: Vec<&String> = names
        .iter()
        .filter(|name| lillux::is_quarantine_leftover_name(std::ffi::OsStr::new(name.as_str())))
        .collect();
    println!("pending directory after the kill: {names:?}");
    anyhow::ensure!(
        leftovers.len() == 1,
        "exactly one quarantine leftover must be in the pending directory: {names:?}"
    );
    anyhow::ensure!(
        !names.contains(&original),
        "the original name {original} must be absent at the cut: {names:?}"
    );

    // The one outcome a settlement has for this state: the original name is
    // free, so the leftover is renamed back and nothing is removed. Shown on a
    // copy, so the real node still settles it itself.
    let scratch = tempfile::tempdir()?;
    let copy_runtime = scratch.path().join("runtime");
    let copy_pending = copy_runtime
        .join("recovery")
        .join("thread-projection")
        .join("pending");
    copy_dir(&pending, &copy_pending)?;
    let settled = ryeos_state::settle_pending_quarantine_leftovers(&copy_runtime)?;
    println!(
        "settlement on the copy: restored={:?} removed={:?}",
        settled.restored, settled.removed
    );
    assert_eq!(settled.removed.len(), 0, "{settled:?}");
    assert_eq!(settled.restored.len(), 1, "{settled:?}");
    let copy_after = entries(&copy_pending)?;
    println!("copy after the settlement: {copy_after:?}");
    assert_eq!(
        copy_after,
        vec![original.clone()],
        "the leftover is renamed back to {original} and nothing else remains"
    );

    // The real node starts again and leaves no leftover.
    h.respawn_with(|command| {
        command.env_remove(ryeos_app::env_contract::PENDING_REMOVAL_TEST_CUT_ENV);
    })
    .await
    .context("respawn the node without the cut")?;
    let after = entries(&pending)?;
    println!("pending directory after the restart: {after:?}");
    anyhow::ensure!(
        !after
            .iter()
            .any(|name| lillux::is_quarantine_leftover_name(std::ffi::OsStr::new(name.as_str()))),
        "the restart must leave no quarantine leftover: {after:?}"
    );
    Ok(())
}
