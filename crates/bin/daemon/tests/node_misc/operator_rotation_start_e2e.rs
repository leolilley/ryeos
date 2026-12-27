//! A node whose operator key was rotated still starts, and the authority log
//! holds the digest of the new key's grant.
//!
//! The node is a real fast-fixture daemon, stopped. `ryeos node operator
//! rotate` runs as the operator does, on the stopped node; the node then
//! starts again. Its setup record names the rotated key, and the log holds the
//! grant file the rotation wrote, so the start finds the signer by its grant.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use common::DaemonHarness;

fn ryeos_as(app_root: &Path, home: &Path, key: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", home)
        .env("HOSTNAME", "testhost")
        .env("NO_COLOR", "1")
        .env("RYEOS_CLIENT_KEY", key)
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

#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_operator_keys_grant_is_in_the_log_and_the_node_starts() {
    let (mut daemon, fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the fast daemon");
    daemon.stop_gracefully().await.expect("stop the daemon");

    let key_path = ryeos_engine::roots::RuntimeRoot::new(daemon.state_path.clone())
        .operator_signing_key_path();
    let old = lillux::crypto::load_signing_key(&key_path).expect("the operator's key");
    let old_fingerprint = lillux::signature::compute_fingerprint(&old.public_key());
    // The client's key is a copy held off the node: a key inside a node's own
    // state is refused as a client key.
    let client_key = daemon.user_space.path().join("operator-client-key.pem");
    std::fs::copy(&key_path, &client_key).expect("copy the operator key off the node");
    std::fs::set_permissions(
        &client_key,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("restrict the copy");
    let rotated = ryeos_as(
        &daemon.state_path,
        daemon.user_space.path(),
        &client_key,
        &[
            "node",
            "operator",
            "rotate",
            "--app-root",
            daemon.state_path.to_str().expect("a UTF-8 app root"),
        ],
    );
    assert!(rotated.status.success(), "{}", printed(&rotated));

    let new = lillux::crypto::load_signing_key(&key_path).expect("the rotated operator key");
    let new_fingerprint = lillux::signature::compute_fingerprint(&new.public_key());
    assert_ne!(new_fingerprint, old_fingerprint, "the key moved");
    let grants = daemon.state_path.join(".ryeos/node/auth/authorized_keys");
    let grant = std::fs::read(grants.join(format!("{new_fingerprint}.toml")))
        .expect("the new key's grant file");
    let digest = lillux::cas::sha256_hex(&grant);
    let node = lillux::crypto::load_signing_key(
        &daemon
            .state_path
            .join(".ryeos/node/identity/private_key.pem"),
    )
    .expect("the node's key");
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &daemon.state_path,
        &node.public_key(),
    )
    .expect("open the authority log");
    assert!(
        log.grant_position(&digest).expect("read the log").is_some(),
        "the log holds the digest of the new key's grant"
    );
    drop(fixture);

    daemon
        .respawn_with(|_| {})
        .await
        .expect("a node whose operator key was rotated starts");
}
