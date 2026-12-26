//! A bundle installed by `ryeos init` and by `ryeos bundle install` leaves the
//! same registration and the same admission record.
//!
//! Two fresh nodes share one operator key. The first is initialised with a
//! profile that names the scheduling bundle, so init installs it. The second is
//! initialised with the core profile, and `ryeos bundle install` then installs
//! the same source. Each driven step is the built `ryeos` binary. What differs
//! legitimately is ignored: the time on the registration's signature line and
//! each node's own root path.

use ryeosd::test_support as common;

use std::path::Path;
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
fn left_behind(app_root: &Path) -> (String, String) {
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
    (registration, record)
}

#[test]
fn init_and_bundle_install_leave_the_same_registration_and_admission_record() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key = held.path().join("operator.pem");
    lillux::crypto::create_signing_key(&key).expect("operator key");

    let (by_init, by_install) = (
        tempfile::tempdir().expect("app root"),
        tempfile::tempdir().expect("app root"),
    );
    let home = tempfile::tempdir().expect("home");

    init(by_init.path(), home.path(), &key, "core-scheduling");

    init(by_install.path(), home.path(), &key, "core");
    let source = common::workspace_root().join("bundles").join(BUNDLE);
    let installed = ryeos(
        by_install.path(),
        home.path(),
        &key,
        &["bundle", "install", BUNDLE, text(&source)],
    );
    assert!(
        installed.status.success(),
        "bundle install failed: {}",
        printed(&installed)
    );

    let (init_registration, init_record) = left_behind(by_init.path());
    let (install_registration, install_record) = left_behind(by_install.path());
    assert_eq!(
        init_registration, install_registration,
        "the registration differs between init and bundle install"
    );
    assert_eq!(
        init_record, install_record,
        "the admission record differs between init and bundle install"
    );
}
