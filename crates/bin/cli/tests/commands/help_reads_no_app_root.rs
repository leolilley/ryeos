//! `ryeos help` reads the install beside the binary and never an app root.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use lillux::crypto::Ed25519SigningKey;

fn ryeos_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ryeos"))
}

/// Run `ryeos <args>` with an empty HOME and, optionally, `RYEOS_APP_ROOT`.
fn run_help(binary: &Path, home: &Path, app_root: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(binary);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("RYEOS_TTY", "never")
        // A test build accepts RYEOS_APP_ROOT only inside its temporary
        // directory; the cleared environment keeps this process's TMPDIR.
        .env("TMPDIR", std::env::temp_dir())
        .current_dir(home);
    if let Some(app_root) = app_root {
        command.env("RYEOS_APP_ROOT", app_root);
    }
    command.output().expect("run ryeos")
}

struct Sandbox {
    _root: tempfile::TempDir,
    home: PathBuf,
    unreadable: PathBuf,
}

fn sandbox() -> Sandbox {
    let root = tempfile::tempdir().expect("tempdir");
    let home = root.path().join("home");
    std::fs::create_dir(&home).expect("home");
    let unreadable = root.path().join("unreadable-app-root");
    lillux::create_dir_exact_mode(&unreadable, 0o000).expect("unreadable dir");
    Sandbox {
        _root: root,
        home,
        unreadable,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_clean(sandbox: &Sandbox, output: &Output) {
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    let named = sandbox.unreadable.to_string_lossy().into_owned();
    assert!(!stdout.contains(&named), "{stdout}");
    assert!(!stderr.contains(&named), "{stderr}");
    assert!(
        !stderr.to_lowercase().contains("permission denied"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_dir(&sandbox.home).expect("read home").count(),
        0,
        "help wrote into HOME"
    );
}

#[test]
fn help_without_an_install_lists_built_ins_and_a_note() {
    let sandbox = sandbox();
    // The test binary sits in the build tree, with no share directory beside it.
    for args in [
        &["help"][..],
        &["help", "--all"][..],
        &["help", "authorize-key"][..],
    ] {
        let output = run_help(
            &ryeos_binary(),
            &sandbox.home,
            Some(&sandbox.unreadable),
            args,
        );
        assert_clean(&sandbox, &output);
        let stdout = text(&output.stdout);
        assert!(
            stdout.contains(ryeos_cli::help_source::NO_INSTALL_NOTE),
            "{args:?}: {stdout}"
        );
    }
    let output = run_help(&ryeos_binary(), &sandbox.home, None, &["help"]);
    assert!(text(&output.stdout).contains("node reissue-registrations"));
}

#[test]
fn help_with_no_node_selected_leaves_home_empty() {
    let sandbox = sandbox();
    let output = run_help(&ryeos_binary(), &sandbox.home, None, &["help"]);
    assert_clean(&sandbox, &output);
    assert!(text(&output.stdout).contains("RYEOS"));

    // `authorize-key` is a bundle command: with no install and no node it
    // cannot be described, and help says why.
    let output = run_help(
        &ryeos_binary(),
        &sandbox.home,
        None,
        &["help", "authorize-key"],
    );
    assert_clean(&sandbox, &output);
    assert!(text(&output.stdout).contains(ryeos_cli::help_source::NO_INSTALL_NOTE));
}

const COMMAND_BODY: &str = "tokens:\n- authorize-key\ndescription: Authorize a key for the node\ndispatch:\n  kind: execute_ref\n  execute: service:identity/authorize-key\n";

/// The package's own `help` item: an installed package answers help only
/// through it.
const HELP_BODY: &str = "tokens:\n- help\ndescription: Open the compact command browser\ndispatch:\n  kind: local_handler\n  handler: help_screen\n  resolve: package\n  availability: any\n";

fn trust_text(key: &Ed25519SigningKey) -> String {
    let verifying = key.public_key();
    ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                verifying.raw_bytes()
            )
        ),
        fingerprint: ryeos_engine::trust::compute_fingerprint(&verifying),
        owner: "test-publisher".to_string(),
    }
    .to_toml()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, text).expect("write");
}

#[test]
fn help_reads_the_install_beside_the_binary_and_skips_unverified_items() {
    let sandbox = sandbox();
    let prefix = tempfile::tempdir().expect("prefix");
    let publisher = Ed25519SigningKey::from_seed(&[7u8; 32]);
    let stranger = Ed25519SigningKey::from_seed(&[9u8; 32]);

    let installed = prefix.path().join("bin").join("ryeos");
    std::fs::create_dir_all(installed.parent().expect("bin")).expect("bin dir");
    let bytes = std::fs::read(ryeos_binary()).expect("read binary");
    lillux::atomic_write_with_mode(&installed, &bytes, 0o755).expect("copy binary");

    let share = prefix.path().join("share").join("ryeos");
    write(
        &share.join(".ryeos/PUBLISHER_TRUST.toml"),
        &trust_text(&publisher),
    );
    write(
        &share.join("core/.ryeos/node/commands/authorize-key.yaml"),
        &lillux::signature::sign_content(COMMAND_BODY, &publisher, "#", None),
    );
    write(
        &share.join("core/.ryeos/node/commands/help.yaml"),
        &lillux::signature::sign_content(HELP_BODY, &publisher, "#", None),
    );
    write(
        &share.join("core/.ryeos/node/commands/forged.yaml"),
        &lillux::signature::sign_content(
            &COMMAND_BODY.replace("authorize-key", "forged-command"),
            &stranger,
            "#",
            None,
        ),
    );

    let output = run_help(
        &installed,
        &sandbox.home,
        Some(&sandbox.unreadable),
        &["help"],
    );
    assert_clean(&sandbox, &output);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("authorize-key"), "{stdout}");
    assert!(!stdout.contains("forged-command"), "{stdout}");
    assert!(
        !stdout.contains(ryeos_cli::help_source::NO_INSTALL_NOTE),
        "{stdout}"
    );

    let output = run_help(
        &installed,
        &sandbox.home,
        Some(&sandbox.unreadable),
        &["help", "authorize-key"],
    );
    assert_clean(&sandbox, &output);
    assert!(
        text(&output.stdout).contains("Authorize a key for the node"),
        "{}",
        text(&output.stdout)
    );
}
