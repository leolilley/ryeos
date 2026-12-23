//! A node whose bundle commands were never admitted sets them aside and says
//! so, and `ryeos init` brings them back.
//!
//! Each step drives the built `ryeos` binary through a real `ryeos init` of
//! the core profile with the operator key supplied and a second holder named
//! with `--holder`. Core's admission record is removed: help, dispatch and
//! doctor then name the command as set aside, with its bundle and the repair.
//! The first holder's grant is removed too: init still completes and reports
//! the bundle with a repair that names the second holder, who holds what the
//! commands need. With the grant back, `ryeos init` admits the commands and
//! the command resolves.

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

/// `ryeos init`; the operator key and the second holder are named on the
/// first run only, a later run over the finished node names neither.
fn init(app_root: &Path, home: &Path, named: Option<(&Path, &str)>) -> Output {
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    let digest = format!("sha256:{}", "a".repeat(64));
    let mut args = vec![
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
        "--json",
    ];
    if let Some((key, holder)) = named {
        args.extend([
            "--operator-key",
            text(key),
            "--operator-custody",
            "file",
            "--holder",
            holder,
        ]);
    }
    ryeos(app_root, home, &args)
}

fn init_report(app_root: &Path, home: &Path, named: Option<(&Path, &str)>) -> Value {
    let output = init(app_root, home, named);
    assert!(output.status.success(), "init failed: {}", printed(&output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("init printed no JSON ({error}): {}", printed(&output)))
}

fn doctor_row(app_root: &Path, home: &Path) -> Value {
    let doctor = ryeos(
        app_root,
        home,
        &["node", "doctor", "--app-root", text(app_root), "--json"],
    );
    let rows: Value = serde_json::from_slice(&doctor.stdout)
        .unwrap_or_else(|error| panic!("doctor printed no JSON ({error}): {}", printed(&doctor)));
    rows["checks"]
        .as_array()
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check["name"] == "bundle_commands")
        })
        .unwrap_or_else(|| panic!("no bundle_commands row: {rows}"))
        .clone()
}

#[test]
fn a_set_aside_command_is_named_by_help_dispatch_and_doctor_and_init_brings_it_back() {
    let held = tempfile::tempdir().expect("the operators' own key directory");
    let key_path = held.path().join("first-operator.pem");
    let first = lillux::crypto::create_signing_key(&key_path).expect("first holder key");
    let first_fingerprint = ryeos_engine::trust::compute_fingerprint(&first.public_key());
    let second = lillux::crypto::create_signing_key(&held.path().join("second-operator.pem"))
        .expect("second holder key");
    let second_fingerprint = ryeos_engine::trust::compute_fingerprint(&second.public_key());
    let second_public = held.path().join("second-operator.pub.pem");
    std::fs::write(
        &second_public,
        second.public_key().to_public_key_pem().expect("Ed25519"),
    )
    .unwrap();
    let holder = format!("{}=file", text(&second_public));

    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    let (app, home) = (app_root.path(), home.path());
    let report = init_report(app, home, Some((&key_path, &holder)));
    assert_eq!(
        report["user_key_fingerprint"],
        first_fingerprint.as_str(),
        "{report}"
    );
    assert!(
        report.get("bundles_not_admitted").is_none(),
        "every command is admitted at init: {report}"
    );
    let ai = app.join(ryeos_engine::AI_DIR);
    let record = ai.join("node/bundle-admissions/core.json");
    assert!(record.exists(), "init admitted core's commands");

    // Core's commands were never admitted: the node starts nothing of them.
    std::fs::remove_file(&record).unwrap();
    let help = ryeos(app, home, &["help", "bundle", "list"]);
    let shown = printed(&help);
    assert!(
        shown.contains("is set aside") && shown.contains("bundle `core`"),
        "{shown}"
    );
    let dispatch = ryeos(app, home, &["bundle", "list"]);
    let shown = printed(&dispatch);
    assert!(
        !dispatch.status.success()
            && shown.contains("is set aside")
            && shown.contains("bundle `core`")
            && shown.contains("ryeos init"),
        "{shown}"
    );
    let row = doctor_row(app, home);
    assert_eq!(row["status"], "warning", "{row}");
    assert!(
        row["detail"]["unadmitted"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|item| item["bundle"] == "core")),
        "{row}"
    );

    // The first holder's grant is gone: init completes and reports the
    // bundle, and the repair names the second holder.
    let grant = ai
        .join("node/auth/authorized_keys")
        .join(format!("{first_fingerprint}.toml"));
    let saved = std::fs::read(&grant).expect("the first holder's grant");
    std::fs::remove_file(&grant).unwrap();
    let report = init_report(app, home, None);
    let left = report["bundles_not_admitted"]
        .as_array()
        .and_then(|left| left.iter().find(|item| item["bundle"] == "core"))
        .unwrap_or_else(|| panic!("init reports core unadmitted: {report}"));
    assert_eq!(left["code"], "bundle_installer_grant_unavailable", "{left}");
    let repair = left["repair"].as_str().expect("a repair");
    assert!(
        repair.contains(second_fingerprint.as_str()) && repair.contains("ryeos bundle install"),
        "{left}"
    );
    assert!(!record.exists(), "nothing was admitted without a grant");

    // The grant is back: init admits the commands and the command resolves.
    std::fs::write(&grant, saved).unwrap();
    let report = init_report(app, home, None);
    assert!(report.get("bundles_not_admitted").is_none(), "{report}");
    assert!(record.exists(), "init admitted core again");
    let dispatch = ryeos(app, home, &["bundle", "list"]);
    assert!(
        !printed(&dispatch).contains("is set aside"),
        "{}",
        printed(&dispatch)
    );
    let help = ryeos(app, home, &["help", "bundle", "list"]);
    assert!(
        !printed(&help).contains("is set aside"),
        "{}",
        printed(&help)
    );
}
