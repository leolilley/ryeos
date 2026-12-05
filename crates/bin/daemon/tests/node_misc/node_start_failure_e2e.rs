//! A repeated `ryeos start` reports a startup failure with the same cause.
//!
//! `ryeos start` reports a failed status only when its failure key (the
//! daemon's pid, start time and update time) differs from the failure it read
//! before launching, so a retained failure never blocks an explicit retry. A
//! retry whose daemon fails the same way must still be refused at once, not at
//! the readiness timeout. Two direct-mode shapes are driven here: a held TCP
//! port (the daemon records its running marker, then fails to bind and records
//! that failure) and a held state lock (the daemon exits before it records any
//! marker, so only the exit of the spawned process tells `start`).

use ryeosd::test_support as common;

use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::time::{Duration, Instant};

use common::DaemonHarness;
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

/// Far below the readiness timeout `ryeos start` waits for otherwise.
const PROMPT_REFUSAL: Duration = Duration::from_secs(120);

struct StartOutcome {
    success: bool,
    text: String,
    elapsed: Duration,
}

/// `bind` re-points a stopped node's endpoint first, which the CLI does under
/// the node's state lock; `None` starts the node as configured.
async fn ryeos_start(harness: &DaemonHarness, bind: Option<SocketAddr>) -> StartOutcome {
    let started = Instant::now();
    let mut command = ryeosd::test_support::unlocked_tokio_command(common::ryeos_binary());
    command
        .args(["start", "--app-root"])
        .arg(&harness.state_path);
    if let Some(bind) = bind {
        command
            .arg("--bind")
            .arg(bind.to_string())
            .arg("--uds-path")
            .arg(&harness.uds_path);
    }
    let run = command
        .env("RYEOS_APP_ROOT", &harness.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", harness.user_space.path())
        .env("HOSTNAME", "testhost")
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(PROMPT_REFUSAL, run)
        .await
        .unwrap_or_else(|_| panic!("`ryeos start` was not refused within {PROMPT_REFUSAL:?}"))
        .expect("run ryeos start");
    StartOutcome {
        success: output.status.success(),
        text: format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        elapsed: started.elapsed(),
    }
}

fn assert_refused(outcome: &StartOutcome, attempt: &str, cause: &str) {
    assert!(
        !outcome.success,
        "the {attempt} start succeeded:\n{}",
        outcome.text
    );
    assert!(
        outcome.elapsed < PROMPT_REFUSAL,
        "the {attempt} start took {:?}:\n{}",
        outcome.elapsed,
        outcome.text
    );
    assert!(
        outcome.text.contains(cause),
        "the {attempt} start does not name `{cause}`:\n{}",
        outcome.text
    );
    assert!(
        !outcome
            .text
            .contains("timed out waiting for RyeOS daemon lifecycle readiness"),
        "the {attempt} start waited out the readiness timeout:\n{}",
        outcome.text
    );
}

async fn stopped_node() -> DaemonHarness {
    let (mut harness, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start fast daemon");
    harness.stop_gracefully().await.expect("orderly stop");
    harness
}

fn held_port() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("hold a local port");
    let address = listener.local_addr().expect("held port address");
    (listener, address)
}

/// Two starts against a port another listener holds: both are refused with
/// the bind failure, the second as promptly as the first.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_start_against_a_held_port_is_refused_at_once() {
    let harness = stopped_node().await;
    let (_listener, bind) = held_port();
    let first = ryeos_start(&harness, Some(bind)).await;
    assert_refused(&first, "first", "failed to bind");
    let second = ryeos_start(&harness, Some(bind)).await;
    assert_refused(&second, "second", "failed to bind");
}

/// Two starts while another holder keeps the node's state lock: the daemon
/// exits before it records a lifecycle marker, so the failure on record is the
/// same for both, and each start is still refused at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_start_whose_daemon_exits_before_its_marker_is_refused_at_once() {
    let harness = stopped_node().await;
    let _state_lock = hold_state_lock(&harness.state_path);
    let first = ryeos_start(&harness, None).await;
    assert_refused(&first, "first", "failed to acquire state lock");
    let second = ryeos_start(&harness, None).await;
    assert_refused(&second, "second", "failed to acquire state lock");
}

fn hold_state_lock(app_root: &Path) -> StateLock {
    StateLock::acquire(&default_lock_path(app_root)).expect("hold the node's state lock")
}
