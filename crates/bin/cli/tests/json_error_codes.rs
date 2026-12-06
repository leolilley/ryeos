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
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("RYEOS_TTY", "never")
        .current_dir(home)
        .output()
        .expect("run ryeos")
}

/// The whole of stdout is one `{"error": {...}}` object; returns it.
fn error_object(output: &Output) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(1), "exit status kept at 1");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    let object = value.as_object().expect("an object");
    assert_eq!(object.len(), 1, "nothing but the error: {stdout}");
    let error = value["error"].as_object().expect("an error object");
    for key in error.keys() {
        assert!(
            matches!(key.as_str(), "code" | "message" | "details"),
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
    value
}

fn home() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

#[test]
fn bundle_resign_reports_the_typed_refusal_code() {
    let home = home();
    let key = home.path().join("key");
    std::fs::write(&key, "not a key").unwrap();
    // A key readable by others is refused with the transport's own code.
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let fingerprint = "a".repeat(64);
    let output = run(
        home.path(),
        &[
            "bundle",
            "resign",
            "--source",
            home.path().to_str().unwrap(),
            "--signing-key",
            key.to_str().unwrap(),
            "--fingerprint",
            &fingerprint,
            "--json",
        ],
    );
    let value = error_object(&output);
    assert_eq!(value["error"]["code"], "client_key_unreadable");
}

#[test]
fn node_upgrade_reports_the_typed_refusal_code_through_its_context() {
    let home = home();
    let app = home.path().join("app");
    let output = run(
        home.path(),
        &[
            "node",
            "upgrade",
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ],
    );
    let value = error_object(&output);
    assert_eq!(value["error"]["code"], "trust_node_identity_unavailable");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("load verified node config:")
    );
}

#[test]
fn node_policy_apply_reports_a_coded_object_and_cli_internal_for_an_uncoded_refusal() {
    let home = home();
    let source = home.path().join("policy.yaml");
    std::fs::write(&source, "a: 1\n").unwrap();
    let app = home.path().join("app");
    let output = run(
        home.path(),
        &[
            "node",
            "policy-apply",
            "external_content",
            source.to_str().unwrap(),
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ],
    );
    let value = error_object(&output);
    // This refusal has no typed source yet, so it takes the catch-all.
    assert_eq!(value["error"]["code"], "cli_internal");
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
