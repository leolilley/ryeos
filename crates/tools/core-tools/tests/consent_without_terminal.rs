//! Item signing with a key file asks for consent at a controlling terminal.
//! A child with no controlling terminal (a new session) and data waiting on its
//! standard input refuses without reading that input, unless it was given the
//! exact `--consent-count`.

use std::io::{Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use lillux::crypto::key_file::{self, KeyFileAlgorithm};

struct Fixture {
    _root: tempfile::TempDir,
    app_root: PathBuf,
    state: PathBuf,
    bundle: PathBuf,
}

/// A throwaway app root holding an operator key file sealed under this
/// process's unlock, and a bundle source whose manifest can be signed.
fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let app_root = root.path().join("app");
    let key_path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).operator_signing_key_path();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    // A test-support build gives the process its own unlock on first use.
    let _ = key_file::process_unlock();
    let key = lillux::crypto::generate_signing_key();
    key_file::create_path(
        &key_path,
        KeyFileAlgorithm::Ed25519,
        &key.to_bytes(),
        "operator",
        &key_file::process_slots().unwrap(),
    )
    .unwrap();
    let bundle = root.path().join("demo");
    let ai_dir = bundle.join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&ai_dir).unwrap();
    std::fs::write(
        ai_dir.join("manifest.source.yaml"),
        "name: demo\nversion: \"0.1.0\"\ndescription: \"consent fixture\"\nrequires_kinds: []\n",
    )
    .unwrap();
    Fixture {
        state: root.path().join("state"),
        _root: root,
        app_root,
        bundle,
    }
}

/// Run `ryeos-core-tools manifest-sign` in a new session with `stdin_file` as
/// its standard input.
fn run(fixture: &Fixture, extra: &[&str], stdin_file: &std::fs::File) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ryeos-core-tools"));
    command
        .arg("manifest-sign")
        .arg(&fixture.bundle)
        .args(extra)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &fixture.state)
        .env("XDG_STATE_HOME", &fixture.state)
        .env("RYEOS_APP_ROOT", &fixture.app_root)
        .stdin(Stdio::from(stdin_file.try_clone().unwrap()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    lillux::crypto::test_unlock::attach_to_command(&mut command).unwrap();
    lillux::process_control::start_in_new_session(&mut command);
    command.output().unwrap()
}

fn stdin_with_data(dir: &Path) -> std::fs::File {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dir.join("stdin"))
        .unwrap();
    file.write_all(b"hunter2\nyes\n").unwrap();
    file.rewind().unwrap();
    file
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn without_a_terminal_the_command_refuses_and_reads_no_standard_input() {
    let fixture = fixture();
    let mut stdin = stdin_with_data(&fixture.app_root);
    let output = run(&fixture, &[], &stdin);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("wallet_consent_requires_tty"),
        "{}",
        stderr(&output)
    );
    // The shared file offset has not moved: nothing was read from stdin.
    assert_eq!(stdin.stream_position().unwrap(), 0);
    assert!(!fixture.bundle.join(".ryeos/manifest.yaml").exists());
}

#[test]
fn a_wrong_consent_count_is_refused_before_anything_is_signed() {
    let fixture = fixture();
    let stdin = stdin_with_data(&fixture.app_root);
    let output = run(&fixture, &["--consent-count", "2"], &stdin);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("wallet_consent_count_mismatch"),
        "{}",
        stderr(&output)
    );
    assert!(!fixture.bundle.join(".ryeos/manifest.yaml").exists());
}

#[test]
fn the_exact_consent_count_opens_the_key_and_signs_without_a_terminal() {
    let fixture = fixture();
    let mut stdin = stdin_with_data(&fixture.app_root);
    let output = run(&fixture, &["--consent-count", "1"], &stdin);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(fixture.bundle.join(".ryeos/manifest.yaml").is_file());
    assert_eq!(stdin.stream_position().unwrap(), 0);
    let journal =
        std::fs::read_to_string(fixture.state.join("ryeos/item-signing.journal")).unwrap();
    assert!(journal.contains(" consent=consent-count "), "{journal}");
}
