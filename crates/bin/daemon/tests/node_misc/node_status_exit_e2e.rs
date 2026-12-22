//! `ryeos node status` exits non-zero, with a stable code, on an uninitialized
//! node and on a failed daemon start, and zero on every other state.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use serde_json::Value;

/// The command's exit success and its JSON report.
fn run(args: &[&str], app_root: &Path, home: &Path) -> (bool, std::process::Output) {
    let output = std::process::Command::new(common::ryeos_binary())
        .args(args)
        .arg("--app-root")
        .arg(app_root)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos");
    (output.status.success(), output)
}

fn status(app_root: &Path, home: &Path) -> (bool, Value) {
    let (ok, output) = run(&["node", "status", "--json"], app_root, home);
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "node status --json printed no JSON ({error}); exit={:?}\nstderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (ok, report)
}

#[test]
fn an_uninitialized_node_fails_with_its_code() {
    let root = tempfile::tempdir().expect("empty app root");
    let (ok, report) = status(root.path(), root.path());
    assert!(!ok, "{report:#}");
    assert_eq!(report["code"], "node_not_initialized", "{report:#}");
    assert!(report.get("NotInitialized").is_some(), "{report:#}");
}

/// With no node, a flag then a word is not a bare `ryeos`: the word is taken
/// as the flag's value only by the lookup, and the init item's own parser
/// refuses it as a usage error before anything is written.
#[test]
fn a_flag_then_a_word_with_no_node_is_a_usage_error_and_writes_nothing() {
    let root = tempfile::tempdir().expect("empty app root");
    let (ok, output) = run(&["--json", "node"], root.path(), root.path());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!ok, "refused: {stderr}");
    assert!(stderr.contains("unexpected argument"), "{stderr}");
    assert!(
        !root.path().join(".ryeos").exists(),
        "no node files are written: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn running_and_stopped_succeed_and_a_failed_start_fails_with_its_code() {
    let (harness, _fixture) = DaemonHarness::start_fast()
        .await
        .expect("start fast daemon");
    let root = harness.state_path.clone();
    let home = harness.user_space.path().to_path_buf();

    let (ok, report) = status(&root, &home);
    assert!(ok, "{report:#}");
    assert!(report.get("Running").is_some(), "{report:#}");
    assert!(report.get("code").is_none(), "{report:#}");

    let (stopped, output) = run(&["stop"], &root, &home);
    assert!(stopped, "{}", String::from_utf8_lossy(&output.stderr));
    let (ok, report) = status(&root, &home);
    assert!(ok, "{report:#}");
    assert!(report.get("Stopped").is_some(), "{report:#}");
    assert!(report.get("code").is_none(), "{report:#}");

    // What a daemon that exited before opening lifecycle control leaves.
    std::fs::write(
        root.join(".ryeos/state/lifecycle.json"),
        serde_json::json!({
            "state": "exited",
            "reason": "startup_failed",
            "pid": 7,
            "started_at": "2026-01-01T00:00:00Z",
            "exited_at": "2026-01-01T00:00:01Z",
            "error": "planted startup failure",
        })
        .to_string(),
    )
    .expect("plant the startup failure");
    let (ok, report) = status(&root, &home);
    assert!(!ok, "{report:#}");
    assert_eq!(report["code"], "daemon_start_failed", "{report:#}");
    assert!(
        report.to_string().contains("planted startup failure"),
        "the daemon's own reason is kept: {report:#}"
    );
}
