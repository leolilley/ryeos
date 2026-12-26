//! A bundle installed by `ryeos init` and by `ryeos bundle install` leaves the
//! same registration and the same admission record.
//!
//! One node is made by `ryeos init` with a profile that names the scheduling
//! bundle, so init installs it. A second node, started once and stopped, has
//! `ryeos bundle install` install the same source. Each driven step is the
//! built `ryeos` binary. What differs legitimately is ignored: the time on the
//! registration's signature line, each node's own root path, and the key that
//! installed the bundle, which is each node's own first holder.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use std::process::Output;

const BUNDLE: &str = "scheduling";

fn ryeos(app_root: &Path, home: &Path, key: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOS_CLIENT_KEY", key)
        .env("HOME", home)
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

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn init(app_root: &Path, home: &Path, key: &Path, profile: &str) {
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    let digest = format!("sha256:{}", "a".repeat(64));
    let output = ryeos(
        app_root,
        home,
        key,
        &[
            "init",
            "--app-root",
            text(app_root),
            "--source",
            text(&bundles),
            "--node-profile",
            profile,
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
            "--confirm-plan",
            "--json",
        ],
    );
    assert!(output.status.success(), "init failed: {}", printed(&output));
}

/// The registration without its signature line, and the admission record, as
/// a node left them, with the node's own root path replaced.
fn left_behind(app_root: &Path) -> (String, serde_json::Value) {
    let ai = app_root.join(ryeos_engine::AI_DIR);
    let root = text(app_root);
    let registration = std::fs::read_to_string(ai.join(format!("node/bundles/{BUNDLE}.yaml")))
        .expect("the bundle's registration");
    let registration = registration
        .split_once('\n')
        .map_or("", |(_, rest)| rest)
        .replace(root, "<app-root>");
    let record = std::fs::read_to_string(ai.join(format!("node/bundle-admissions/{BUNDLE}.json")))
        .expect("the bundle's admission record")
        .replace(root, "<app-root>");
    // The record is signed by the node: the signature line carries a time and
    // the node's signature, the body is what the install admitted.
    let mut record: serde_json::Value =
        serde_json::from_str(&lillux::signature::strip_signature_lines(&record))
            .expect("the admission record is JSON");
    record["installer"] = "<first holder>".into();
    (registration, record)
}

#[tokio::test(flavor = "multi_thread")]
async fn init_and_bundle_install_leave_the_same_registration_and_admission_record() {
    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key = held.path().join("operator.pem");
    lillux::crypto::create_signing_key(&key).expect("operator key");
    let by_init = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    init(by_init.path(), home.path(), &key, "core-scheduling");

    let (mut node, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");
    let source = common::workspace_root().join("bundles").join(BUNDLE);
    let installed = std::process::Command::new(common::ryeos_binary())
        .args(["bundle", "install", BUNDLE, text(&source)])
        .env("RYEOS_APP_ROOT", &node.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", node.user_space.path())
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos");
    assert!(
        installed.status.success(),
        "bundle install failed: {}",
        printed(&installed)
    );

    let (init_registration, init_record) = left_behind(by_init.path());
    let (install_registration, install_record) = left_behind(&node.state_path);
    assert_eq!(
        init_registration, install_registration,
        "the registration differs between init and bundle install"
    );
    assert_eq!(
        init_record, install_record,
        "the admission record differs between init and bundle install"
    );
}
