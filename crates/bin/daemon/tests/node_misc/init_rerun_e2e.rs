//! A node whose first `ryeos init` supplied its own operator key keeps that key
//! off its volume, so a later run is told apart from a first run by what the
//! root holds: a second `ryeos init` over it, with one genesis holder or two,
//! is a run over an existing node, and `ryeos node upgrade` applies its plan
//! over it.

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
/// first run supplied one, and a second genesis holder when given.
fn init(app_root: &Path, home: &Path, key: &Path, holder: Option<&str>) -> Output {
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
        "--operator-key",
        text(key),
        "--operator-custody",
        "file",
        "--confirm-plan",
        "--json",
    ];
    if let Some(holder) = holder {
        args.extend(["--holder", holder]);
    }
    ryeos(app_root, home, &args)
}

fn init_report(app_root: &Path, home: &Path, key: &Path, holder: Option<&str>) -> Value {
    let output = init(app_root, home, key, holder);
    assert!(output.status.success(), "init failed: {}", printed(&output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("init printed no JSON ({error}): {}", printed(&output)))
}

fn second_holder(dir: &Path) -> String {
    let second = lillux::crypto::create_signing_key(&dir.join("second-operator.pem"))
        .expect("second holder key");
    let public = dir.join("second-operator.pub.pem");
    std::fs::write(
        &public,
        second.public_key().to_public_key_pem().expect("Ed25519"),
    )
    .unwrap();
    format!("{}=file", text(&public))
}

fn supplied_key(dir: &Path) -> std::path::PathBuf {
    let key_path = dir.join("operator.pem");
    lillux::crypto::create_signing_key(&key_path).expect("operator key");
    key_path
}

/// Every file under the node's authority log and its grant files, by relative
/// path and content digest: a run that wrote genesis again or rewrote a grant
/// changes it.
fn authority_files(app_root: &Path, dirs: &[&str]) -> std::collections::BTreeMap<String, String> {
    let ai = app_root.join(ryeos_engine::AI_DIR);
    let mut found = std::collections::BTreeMap::new();
    let mut pending = dirs.iter().map(|dir| ai.join(dir)).collect::<Vec<_>>();
    while let Some(path) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read an authority file");
                found.insert(
                    path.strip_prefix(&ai).unwrap().display().to_string(),
                    lillux::cas::sha256_hex(&bytes),
                );
            }
        }
    }
    found
}

/// The lines of the node's authority log, one entry each.
fn log_lines(app_root: &Path) -> Vec<String> {
    let path = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/authority-log/log.jsonl");
    std::fs::read_to_string(&path)
        .expect("the node's authority log")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn entry_kind(line: &str) -> String {
    let entry: Value = serde_json::from_str(line).expect("a log entry");
    entry["envelope"]["kind"]
        .as_str()
        .expect("an entry kind")
        .to_owned()
}

/// A second `ryeos init` leaves the authority log and every grant file as the
/// first run wrote them.
fn assert_second_init_writes_no_genesis(
    app_root: &Path,
    home: &Path,
    key: &Path,
    holder: Option<&str>,
) {
    init_report(app_root, home, key, holder);
    let before = authority_files(app_root, &["node/authority-log", "node/auth"]);
    assert!(
        before
            .keys()
            .any(|path| path.starts_with("node/authority-log")),
        "the first run wrote an authority log: {before:?}"
    );
    init_report(app_root, home, key, holder);
    assert_eq!(
        before,
        authority_files(app_root, &["node/authority-log", "node/auth"]),
        "a second init wrote genesis again or changed a grant"
    );
}

#[test]
fn a_second_init_over_a_node_set_up_with_an_operator_key_succeeds() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = supplied_key(held.path());
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    assert_second_init_writes_no_genesis(app_root.path(), home.path(), &key_path, None);
}

#[test]
fn a_second_init_over_a_node_with_two_genesis_holders_succeeds() {
    let held = tempfile::tempdir().expect("the operators' own key directory");
    let key_path = supplied_key(held.path());
    let holder = second_holder(held.path());
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    assert_second_init_writes_no_genesis(app_root.path(), home.path(), &key_path, Some(&holder));
}

fn volume_key_path(app_root: &Path) -> std::path::PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path()
}

/// The authority log keeps what it held and gains only core's re-admission.
fn assert_only_core_readmitted(app: &Path, log_before: &[String]) {
    let log_after = log_lines(app);
    assert!(
        log_after.starts_with(log_before),
        "init rewrote entries the log already held"
    );
    let added = &log_after[log_before.len()..];
    assert!(!added.is_empty(), "re-admitting core is a logged act");
    for line in added {
        assert_eq!(entry_kind(line), "bundle_install", "{line}");
    }
}

#[test]
fn node_upgrade_over_a_supplied_key_node_is_refused_typed_and_a_hand_init_restores_core() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = supplied_key(held.path());
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    let (app, home) = (app_root.path(), home.path());
    init_report(app, home, &key_path, None);
    // Commands no record admits are what the upgrade's init is planned for.
    let record = app
        .join(ryeos_engine::AI_DIR)
        .join("node/bundle-admissions/core.json");
    std::fs::remove_file(&record).expect("init admitted core");
    let bundles = common::workspace_root().join("bundles");
    let upgrade = |extra: &[&str]| {
        let mut args = vec![
            "node",
            "upgrade",
            "--app-root",
            text(app),
            "--source",
            text(&bundles),
        ];
        args.extend_from_slice(extra);
        ryeos(app, home, &args)
    };
    let printed_plan = printed(&upgrade(&["--dry-run"]));
    let digest = printed_plan
        .lines()
        .find_map(|line| line.strip_prefix("plan digest: "))
        .unwrap_or_else(|| panic!("the plan prints its digest: {printed_plan}"))
        .trim()
        .to_owned();
    let files_before = authority_files(app, &["node/authority-log", "node/auth"]);
    let refused = upgrade(&[
        "--replace-node-policy-generation",
        "--replace-substrate-identity",
        "--confirm",
        &digest,
    ]);
    let shown = printed(&refused);
    assert!(
        !refused.status.success() && shown.contains("operator_key_required"),
        "{shown}"
    );
    assert!(
        !volume_key_path(app).exists(),
        "the refused init left a key on the volume"
    );
    assert_eq!(
        files_before,
        authority_files(app, &["node/authority-log", "node/auth"]),
        "the refused init changed the authority log or a grant"
    );
    assert!(!record.exists(), "the refused init admitted nothing");
    // The hand step restores core; the log keeps its genesis entries.
    let log_before = log_lines(app);
    let grants_before = authority_files(app, &["node/auth"]);
    init_report(app, home, &key_path, None);
    assert!(record.exists(), "the hand init admitted core again");
    assert_only_core_readmitted(app, &log_before);
    assert_eq!(grants_before, authority_files(app, &["node/auth"]));
}

#[test]
fn a_key_stray_on_the_volume_is_refused_naming_both_fingerprints_until_it_is_removed() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = supplied_key(held.path());
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    let (app, home) = (app_root.path(), home.path());
    init_report(app, home, &key_path, None);
    let stray_path = volume_key_path(app);
    std::fs::create_dir_all(stray_path.parent().unwrap()).unwrap();
    let stray = lillux::crypto::create_signing_key(&stray_path).expect("a stray key");
    let stray_fp = ryeos_engine::trust::compute_fingerprint(&stray.public_key());
    let refused = init(app, home, &key_path, None);
    let shown = printed(&refused);
    assert!(
        !refused.status.success()
            && shown.contains("operator_key_stray_on_volume")
            && shown.contains(&stray_fp),
        "{shown}"
    );
    std::fs::remove_file(&stray_path).unwrap();
    init_report(app, home, &key_path, None);
}
