//! A failing `--json` command writes one error object as the whole of stdout
//! and keeps the text on stderr; the exit status stays 1.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn ryeos_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ryeos"))
}

fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(ryeos_binary())
        .args(args)
        .env_clear()
        // Every run names the app root through the environment as well as
        // `--app-root`, so nothing falls back to a default one.
        .env("RYEOS_APP_ROOT", home.join("app"))
        .env("PATH", "/usr/bin:/bin")
        // A test build of the binary honours the app root only inside its
        // temporary directory, so the child keeps this test's temporary
        // directory instead of the default one.
        .env("TMPDIR", std::env::temp_dir())
        .env("HOME", home)
        .env("RYEOS_TTY", "never")
        .current_dir(home)
        .output()
        .expect("run ryeos")
}

/// The whole of stdout is one `{"error": {...}}` object, with the same fix
/// the text diagnostic names on stderr; returns it.
fn error_object(output: &Output) -> serde_json::Value {
    assert_eq!(
        output.status.code(),
        Some(1),
        "exit status kept at 1; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    let object = value.as_object().expect("an object");
    assert_eq!(object.len(), 1, "nothing but the error: {stdout}");
    let error = value["error"].as_object().expect("an error object");
    for key in error.keys() {
        assert!(
            matches!(key.as_str(), "code" | "message" | "fix" | "details"),
            "unexpected key {key}"
        );
    }
    let code = error["code"].as_str().expect("a code");
    assert!(
        code.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "{code}"
    );
    let message = error["message"].as_str().expect("a message");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(message.lines().next().unwrap()),
        "stderr keeps the text: {stderr}"
    );
    let fix = error["fix"].as_str().expect("a fix");
    assert!(!fix.is_empty(), "every failure names its fix");
    assert!(
        stderr.contains(fix),
        "the object's fix is the one stderr names: {stderr}"
    );
    value
}

fn home() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

#[test]
fn bundle_resign_reports_its_typed_refusal_code() {
    let home = home();
    let output = run(
        home.path(),
        &[
            "bundle",
            "resign",
            "--source",
            home.path().to_str().unwrap(),
            "--signing-key",
            home.path().join("key").to_str().unwrap(),
            "--fingerprint",
            "not-hex",
            "--json",
        ],
    );
    let value = error_object(&output);
    assert_eq!(
        value["error"]["code"],
        "bundle_resign_registry_root_required"
    );
}

#[test]
fn node_upgrade_reports_its_typed_refusal_code() {
    let home = home();
    let app = home.path().join("app");
    let source = home.path().join("source");
    std::fs::create_dir(&source).unwrap();
    let output = run(
        home.path(),
        &[
            "node",
            "upgrade",
            "--source",
            source.to_str().unwrap(),
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ],
    );
    let value = error_object(&output);
    assert_eq!(value["error"]["code"], "upgrade_node_not_initialized");
    assert!(
        value["error"]["fix"]
            .as_str()
            .unwrap()
            .contains("a new node needs `ryeos init`"),
        "{value}"
    );
}

#[test]
fn a_registry_refusal_keeps_the_trust_codes_own_code() {
    let home = home();
    let output = run(home.path(), &["bundle", "list", "--json"]);
    let value = error_object(&output);
    assert_eq!(value["error"]["code"], "trust_node_identity_unavailable");
}

#[test]
fn node_policy_apply_reports_its_unreadable_source_code() {
    let home = home();
    let app = home.path().join("app");
    let missing = home.path().join("missing-policy.yaml");
    let output = run(
        home.path(),
        &[
            "node",
            "policy-apply",
            "external_content",
            missing.to_str().unwrap(),
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ],
    );
    let value = error_object(&output);
    assert_eq!(value["error"]["code"], "policy_source_unreadable");
    assert_eq!(
        value["error"]["fix"],
        "check that the policy source names a readable file, then retry"
    );
}

#[test]
fn without_json_stdout_stays_empty_on_failure() {
    let home = home();
    let app = home.path().join("app");
    let output = run(
        home.path(),
        &["node", "upgrade", "--app-root", app.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}
