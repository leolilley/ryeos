//! End to end through the CLI: an operator backs up a node's credentials and
//! verifies the backup offline, and exports the node's revocations while it
//! runs.
//!
//! Every case drives the built `ryeos` binary. The revocation export is taken
//! from the live node and verifies against the pinned node. The recovery key
//! is created outside the app root and only its public half is printed. The
//! backup is written from the stopped node; it verifies against the pinned
//! node with and without the recovery key, says so when no node is pinned,
//! and refuses a pin of another node. The node starts again afterwards.
//! A restore and a credential rotation each refuse a running node, finish on
//! the stopped node, and leave a node that starts.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use common::DaemonHarness;
use serde_json::Value;

fn ryeos(h: &DaemonHarness, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .arg("--json")
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", h.user_space.path())
        .env("NO_COLOR", "1")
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

fn succeeded(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed: {}",
        printed(output)
    );
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{what} printed no JSON ({error}): {}", printed(output)))
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn node_fingerprint(h: &DaemonHarness) -> String {
    let identity = ryeos_node_runtime::identity::NodeIdentity::load_public_identity(
        &ryeos_engine::trust::node_public_identity_path(&h.state_path),
    )
    .expect("read the node's public identity");
    format!(
        "fp:{}",
        identity
            .verified_fingerprint()
            .expect("the public identity verifies")
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_credential_backup_verifies_offline_and_a_live_export_carries_the_revocations() {
    let (mut h, _fixture) = DaemonHarness::start_fast().await.expect("start the node");
    let node = node_fingerprint(&h);
    let outside = tempfile::tempdir().expect("a directory outside the app root");

    let export = outside.path().join("revocations.tar");
    succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "authorization",
                "export-revocations",
                "--out",
                text(&export),
            ],
        ),
        "the live revocation export",
    );
    let verified = succeeded(
        &ryeos(
            &h,
            &["node", "backup", "verify", text(&export), "--node", &node],
        ),
        "verifying the export",
    );
    assert_eq!(
        verified["report"]["kind"], "ryeos/node-revocation-export/v1",
        "{verified}"
    );

    let recovery_key = outside.path().join("recovery.key");
    let created = ryeos(
        &h,
        &[
            "node",
            "backup",
            "recovery-key",
            "create",
            "--out",
            text(&recovery_key),
        ],
    );
    assert!(
        !printed(&created).contains("x25519-secret"),
        "the recovery key is never printed"
    );
    let created = succeeded(&created, "creating the recovery key");
    let recipient = created["recipient"]
        .as_str()
        .expect("the recovery key's public half")
        .to_owned();
    let inside = h.state_path.join("recovery.key");
    let refused = ryeos(
        &h,
        &[
            "node",
            "backup",
            "recovery-key",
            "create",
            "--out",
            text(&inside),
        ],
    );
    assert!(
        !refused.status.success()
            && printed(&refused).contains("credential_recovery_key_inside_app_root"),
        "{}",
        printed(&refused)
    );

    h.stop_gracefully().await.expect("stop the node");
    let backup = outside.path().join("credentials.tar");
    succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "create",
                "--recipient",
                &recipient,
                "--out",
                text(&backup),
            ],
        ),
        "the backup of the stopped node",
    );
    let full = succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "verify",
                text(&backup),
                "--node",
                &node,
                "--recovery-key",
                text(&recovery_key),
            ],
        ),
        "verifying the backup with the recovery key",
    );
    assert_eq!(full["report"]["kind"], "ryeos/node-credential-backup/v1");
    assert_eq!(full["report"]["sealed_files_opened"], true, "{full}");
    assert_eq!(full["report"]["node_pinned"], true, "{full}");
    assert!(
        full["report"]["grant_records"].as_u64().unwrap_or(0) >= 1,
        "{full}"
    );

    let unpinned = succeeded(
        &ryeos(&h, &["node", "backup", "verify", text(&backup)]),
        "verifying the backup unpinned",
    );
    assert_eq!(unpinned["report"]["node_pinned"], false, "{unpinned}");

    let other = format!("fp:{}", "0".repeat(64));
    let wrong = ryeos(
        &h,
        &["node", "backup", "verify", text(&backup), "--node", &other],
    );
    assert!(
        !wrong.status.success() && printed(&wrong).contains("credential_backup_pin_mismatch"),
        "{}",
        printed(&wrong)
    );

    h.respawn_with(|_| {})
        .await
        .expect("the node starts again after its backup");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_needs_a_stopped_node_and_the_node_starts_on_what_it_restored() {
    let (mut h, _fixture) = DaemonHarness::start_fast().await.expect("start the node");
    let node = node_fingerprint(&h);
    let outside = tempfile::tempdir().expect("a directory outside the app root");
    let recovery_key = outside.path().join("recovery.key");
    let created = succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "recovery-key",
                "create",
                "--out",
                text(&recovery_key),
            ],
        ),
        "creating the recovery key",
    );
    let recipient = created["recipient"]
        .as_str()
        .expect("public half")
        .to_owned();
    let export = outside.path().join("revocations.tar");
    succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "authorization",
                "export-revocations",
                "--out",
                text(&export),
            ],
        ),
        "the live revocation export",
    );
    h.stop_gracefully().await.expect("stop the node");
    let backup = outside.path().join("credentials.tar");
    succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "create",
                "--recipient",
                &recipient,
                "--out",
                text(&backup),
            ],
        ),
        "the backup of the stopped node",
    );
    let restore_args = [
        "node",
        "backup",
        "restore",
        text(&backup),
        "--node",
        &node,
        "--recovery-key",
        text(&recovery_key),
        "--revocations",
        text(&export),
    ];

    h.respawn_with(|_| {}).await.expect("the node starts");
    let running = ryeos(&h, &restore_args);
    assert!(
        !running.status.success() && printed(&running).contains("restore_node_running"),
        "{}",
        printed(&running)
    );

    h.stop_gracefully().await.expect("stop the node again");
    let restored = succeeded(&ryeos(&h, &restore_args), "the restore");
    assert_eq!(
        restored["restore"]["node_fingerprint"],
        node.trim_start_matches("fp:")
    );
    assert_eq!(
        restored["restore"]["exports"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(
        h.state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/restore/receipt.json")
            .is_file(),
        "{restored}"
    );
    assert!(
        restored["restore"]["stated_limits"]
            .as_array()
            .is_some_and(|limits| limits.len() == 2),
        "{restored}"
    );
    h.respawn_with(|_| {})
        .await
        .expect("the node starts on the restored credentials");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_credential_rotation_needs_a_stopped_node_and_the_node_starts_on_the_new_keys() {
    let (mut h, _fixture) = DaemonHarness::start_fast().await.expect("start the node");
    let running = ryeos(&h, &["node", "credentials", "rotate"]);
    assert!(
        !running.status.success() && printed(&running).contains("node_running_trust_change"),
        "{}",
        printed(&running)
    );

    h.stop_gracefully().await.expect("stop the node");
    let rotated = succeeded(
        &ryeos(&h, &["node", "credentials", "rotate"]),
        "the rotation of the stopped node",
    );
    let steps = rotated["receipt"]["body"]["steps"]
        .as_array()
        .expect("the receipt lists its steps");
    let names: Vec<_> = steps.iter().map(|step| step["step"].clone()).collect();
    assert_eq!(names, ["vault", "operator", "authoring"], "{rotated}");
    for step in steps {
        if step["skipped"].is_null() {
            assert_ne!(
                step["old_fingerprint"], step["new_fingerprint"],
                "{rotated}"
            );
        }
    }
    assert!(
        steps
            .iter()
            .any(|step| step["step"] == "operator" && step["skipped"].is_null()),
        "the operator key is rotated: {rotated}"
    );
    assert!(
        h.state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/rotate/receipt.json")
            .is_file(),
        "{rotated}"
    );
    assert!(
        !h.state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/rotate/journal.json")
            .exists(),
        "a finished rotation leaves no journal"
    );
    h.respawn_with(|_| {})
        .await
        .expect("the node starts on the rotated keys");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_whose_credentials_were_removed_is_restored_whole_and_starts() {
    let (mut h, _fixture) = DaemonHarness::start_fast().await.expect("start the node");
    let node = node_fingerprint(&h);
    let outside = tempfile::tempdir().expect("a directory outside the app root");
    let recovery_key = outside.path().join("recovery.key");
    let created = succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "recovery-key",
                "create",
                "--out",
                text(&recovery_key),
            ],
        ),
        "creating the recovery key",
    );
    let recipient = created["recipient"]
        .as_str()
        .expect("public half")
        .to_owned();
    let export = outside.path().join("revocations.tar");
    succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "authorization",
                "export-revocations",
                "--out",
                text(&export),
            ],
        ),
        "the live revocation export",
    );
    h.stop_gracefully().await.expect("stop the node");
    let backup = outside.path().join("credentials.tar");
    succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "create",
                "--recipient",
                &recipient,
                "--out",
                text(&backup),
            ],
        ),
        "the backup of the stopped node",
    );

    // Every credential tree goes, as a lost disk or a removed node leaves it:
    // the node key, the vault, the key homes, the grants, the trust tree, the
    // sealed store and the offline-operation ledger.
    let ai = h.state_path.join(ryeos_engine::AI_DIR);
    for tree in [
        "node/identity",
        "node/vault",
        "node/operator",
        "node/authoring",
        "node/auth",
        "node/trust",
        "state/secrets",
        "state/offline-operations/ledger",
    ] {
        let path = ai.join(tree);
        if path.exists() {
            std::fs::remove_dir_all(&path).unwrap_or_else(|error| panic!("remove {tree}: {error}"));
        }
    }
    assert!(
        !ai.join("node/identity/private_key.pem").exists(),
        "the node key is gone before the restore"
    );

    let restored = succeeded(
        &ryeos(
            &h,
            &[
                "node",
                "backup",
                "restore",
                text(&backup),
                "--node",
                &node,
                "--recovery-key",
                text(&recovery_key),
                "--revocations",
                text(&export),
            ],
        ),
        "the restore onto the removed node",
    );
    assert_eq!(
        restored["restore"]["node_fingerprint"],
        node.trim_start_matches("fp:"),
        "{restored}"
    );
    assert_eq!(node_fingerprint(&h), node, "the same identity is back");
    assert!(
        ai.join("node/identity/private_key.pem").is_file(),
        "the node key is restored from its sealed copy"
    );
    h.respawn_with(|_| {})
        .await
        .expect("the node starts on the credentials it restored");
}
