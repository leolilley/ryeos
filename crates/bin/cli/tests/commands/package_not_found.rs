//! A binary with no installed package beside it refuses a verb that neither
//! it nor the selected node holds with `package_not_found`, naming where it
//! looked and the install step. A damaged node answers with its own fault.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ryeos_cli::help_source::{HelpSource, load_package_commands, share_dir_for_executable};
use ryeos_cli::package_dispatch::{
    FsReads, NO_PACKAGE_EITHER, PACKAGE_NOT_FOUND, refuse_package_verb_without_install,
};

fn ryeos_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ryeos"))
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// A node whose config cannot verify: a run that loaded it would fail with a
/// node error, never `package_not_found`.
fn damaged_node(root: &Path) -> PathBuf {
    let app_root = root.join("app");
    let node = app_root.join(".ryeos/node");
    std::fs::create_dir_all(&node).unwrap();
    std::fs::write(node.join("config.yaml"), "not: [a verified config").unwrap();
    app_root
}

fn run(home: &Path, app_root: &Path, words: &[&str]) -> Output {
    Command::new(ryeos_binary())
        .args(words)
        .env_clear()
        .env("RYEOS_APP_ROOT", app_root)
        .env("PATH", "/usr/bin:/bin")
        // A test build honours the app root only inside its temporary
        // directory.
        .env("TMPDIR", std::env::temp_dir())
        .env("HOME", home)
        .env("RYEOS_TTY", "never")
        .current_dir(home)
        .output()
        .expect("run ryeos")
}

fn json_error(output: &Output, verb: &[&str]) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(1), "{verb:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|_| panic!("{verb:?}: one JSON error object: {stdout}"))
}

fn bare_share() -> PathBuf {
    let share = share_dir_for_executable(&ryeos_binary()).unwrap();
    assert!(
        !share.exists(),
        "the test binary must have no package beside it: {}",
        share.display()
    );
    share
}

const VERBS: [&[&str]; 5] = [
    &["init"],
    &["start"],
    &["stop"],
    &["node", "host", "setup"],
    &["no-such-verb"],
];

#[test]
fn a_bare_binary_with_no_node_refuses_each_verb_naming_where_it_looked() {
    let share = bare_share();
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let app_root = root.path().join("app");
    std::fs::create_dir(&app_root).unwrap();
    for verb in VERBS {
        let mut words = verb.to_vec();
        words.push("--json");
        let error = json_error(&run(&home, &app_root, &words), verb);
        assert_eq!(
            error["error"]["code"], PACKAGE_NOT_FOUND,
            "{verb:?}: {error:#}"
        );
        let text = error.to_string();
        assert!(
            text.contains(&share.display().to_string()),
            "{verb:?}: {text}"
        );
        assert!(text.contains("./ryeos install"), "{verb:?}: {text}");
    }
}

#[test]
fn a_bare_binary_over_a_damaged_node_answers_with_the_nodes_fault_and_the_missing_package() {
    bare_share();
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let app_root = damaged_node(root.path());
    for verb in VERBS {
        let mut words = verb.to_vec();
        words.push("--json");
        let error = json_error(&run(&home, &app_root, &words), verb);
        assert_ne!(
            error["error"]["code"], PACKAGE_NOT_FOUND,
            "{verb:?}: {error:#}"
        );
        let text = error.to_string();
        assert!(text.contains(NO_PACKAGE_EITHER), "{verb:?}: {text}");
    }
}

#[test]
fn the_refusal_answers_with_no_install_and_flags_do_not_hide_the_verb() {
    let empty = tempfile::tempdir().unwrap();
    let none = load_package_commands(empty.path());
    assert_eq!(none.source, HelpSource::BuiltinOnly);
    let looked = empty.path().join("share/ryeos");
    let no_node = empty.path().join("app");
    let unread = |_: &Path| -> anyhow::Result<ryeos_app::node_config::NodeConfigSnapshot> {
        panic!("no node: its config is not read")
    };
    let error = refuse_package_verb_without_install(
        &args(&[
            "--app-root",
            "/elsewhere",
            "init",
            "--node-profile",
            "standard",
        ]),
        &none,
        Some(&looked),
        &no_node,
        &FsReads,
        &unread,
    )
    .unwrap_err();
    assert_eq!(error.code(), PACKAGE_NOT_FOUND);
    assert!(
        error.to_string().contains(&looked.display().to_string()),
        "{error}"
    );
    // A bare `ryeos` is the binary's own.
    refuse_package_verb_without_install(&[], &none, Some(&looked), &no_node, &FsReads, &unread)
        .unwrap();
}

#[test]
fn with_a_package_installed_the_verbs_are_left_to_it() {
    let share = tempfile::tempdir().unwrap();
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[11u8; 32]);
    let verifying = key.public_key();
    let trust = ryeos_engine::trust::PublisherTrustDoc {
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
    .to_toml();
    let trust_path = share.path().join(".ryeos/PUBLISHER_TRUST.toml");
    std::fs::create_dir_all(trust_path.parent().unwrap()).unwrap();
    std::fs::write(&trust_path, trust).unwrap();
    let installed = load_package_commands(share.path());
    assert!(matches!(installed.source, HelpSource::Installed(_)));
    let unread = |_: &Path| -> anyhow::Result<ryeos_app::node_config::NodeConfigSnapshot> {
        panic!("with a package installed nothing is read")
    };
    for verb in VERBS {
        refuse_package_verb_without_install(
            &args(verb),
            &installed,
            Some(share.path()),
            share.path(),
            &FsReads,
            &unread,
        )
        .unwrap_or_else(|error| panic!("{verb:?}: {error}"));
    }
}
