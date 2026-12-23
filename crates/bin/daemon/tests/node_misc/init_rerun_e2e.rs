//! A second `ryeos init` over a node whose first run supplied its own
//! operator key is refused with `authority_log_genesis_mismatch`, because the
//! start is classified as a first run whenever the key file is not on the
//! node's volume, before the completion record is read. A node whose key
//! init made itself re-initialises. This test pins the refusal as a failing
//! test and stays ignored until the defect has its fix.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use serde_json::Value;

fn ryeos(app_root: &Path, home: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("RYEOS_CLIENT_KEY")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

fn printed(output: &Output) -> String {
    format!(
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

/// `ryeos init` with the operator key named, as on every run of a node whose
/// first run supplied one.
fn init(app_root: &Path, home: &Path, key: &Path) -> Output {
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    let digest = format!("sha256:{}", "a".repeat(64));
    let args = vec![
        "init",
        "--app-root",
        text(app_root),
        "--source",
        text(&bundles),
        "--node-profile",
        "core",
        "--host-class",
        "local",
        "--trust-file",
        text(&trust),
        "--substrate-image-digest",
        &digest,
        "--substrate-protocol",
        "1",
        "--operator-key",
        text(key),
        "--operator-custody",
        "file",
        "--json",
    ];
    ryeos(app_root, home, &args)
}

fn init_report(app_root: &Path, home: &Path, key: &Path) -> Value {
    let output = init(app_root, home, key);
    assert!(output.status.success(), "init failed: {}", printed(&output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("init printed no JSON ({error}): {}", printed(&output)))
}

#[test]
#[ignore = "known defect: a second init over a node first set up with --operator-key is refused as a genesis mismatch"]
fn a_second_init_over_a_node_set_up_with_an_operator_key_succeeds() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = held.path().join("operator.pem");
    lillux::crypto::create_signing_key(&key_path).expect("operator key");
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    init_report(app_root.path(), home.path(), &key_path);
    let record = app_root
        .path()
        .join(ryeos_engine::AI_DIR)
        .join("node/bundle-admissions/core.json");
    assert!(record.exists(), "init admitted core");
    std::fs::remove_file(&record).unwrap();
    init_report(app_root.path(), home.path(), &key_path);
}
