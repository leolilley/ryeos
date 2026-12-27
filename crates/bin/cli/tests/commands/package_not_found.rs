//! A binary with no installed package beside it refuses a package verb with
//! `package_not_found`, naming where it looked and the install step, and
//! reads no app root or node config first.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ryeos_cli::help_source::{HelpSource, load_package_commands, share_dir_for_executable};
use ryeos_cli::package_dispatch::{
    PACKAGE_NOT_FOUND, PACKAGE_ONLY_VERBS, refuse_package_verb_without_install,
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

#[test]
fn a_bare_binary_refuses_each_package_verb_naming_where_it_looked() {
    let share = share_dir_for_executable(&ryeos_binary()).unwrap();
    assert!(
        !share.exists(),
        "the test binary must have no package beside it: {}",
        share.display()
    );
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let app_root = damaged_node(root.path());
    for verb in [
        &["init"][..],
        &["start"],
        &["stop"],
        &["node", "host", "setup"],
    ] {
        let mut words = verb.to_vec();
        words.push("--json");
        let output = run(&home, &app_root, &words);
        assert_eq!(output.status.code(), Some(1), "{verb:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let error: serde_json::Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|_| panic!("{verb:?}: one JSON error object: {stdout}"));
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
fn the_refusal_reads_nothing_and_answers_only_package_verbs_with_no_install() {
    let empty = tempfile::tempdir().unwrap();
    let none = load_package_commands(empty.path());
    assert_eq!(none.source, HelpSource::BuiltinOnly);
    let looked = empty.path().join("share/ryeos");
    for verb in PACKAGE_ONLY_VERBS {
        let error =
            refuse_package_verb_without_install(&args(verb), &none, Some(&looked)).unwrap_err();
        assert_eq!(error.code(), PACKAGE_NOT_FOUND, "{verb:?}");
        assert!(
            error.to_string().contains(&looked.display().to_string()),
            "{error}"
        );
    }
    // Flags and an app root selection before the verb do not hide it.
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
    )
    .unwrap_err();
    assert_eq!(error.code(), PACKAGE_NOT_FOUND);
    // A built-in command still runs with no package.
    for builtin in [&["node", "reissue-registrations"][..], &["help"]] {
        refuse_package_verb_without_install(&args(builtin), &none, Some(&looked))
            .unwrap_or_else(|error| panic!("{builtin:?}: {error}"));
    }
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
    for verb in PACKAGE_ONLY_VERBS {
        refuse_package_verb_without_install(&args(verb), &installed, Some(share.path()))
            .unwrap_or_else(|error| panic!("{verb:?}: {error}"));
    }
}

/// The verbs the binary names itself are exactly the shipped items that
/// resolve from the package.
#[test]
fn the_package_only_verbs_are_the_shipped_package_resolved_items() {
    let bundles = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut shipped = Vec::new();
    for bundle in std::fs::read_dir(&bundles).unwrap() {
        let commands = bundle.unwrap().path().join(".ryeos/node/commands");
        let Ok(entries) = std::fs::read_dir(&commands) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            if !text.lines().any(|line| line.trim() == "resolve: package") {
                continue;
            }
            // The help verbs are items of the package too, but they answer
            // with no package installed (see `with_no_package_only_built_in_help_answers`).
            if text.lines().any(|line| {
                matches!(
                    line.trim(),
                    "handler: help_screen" | "handler: commands_screen"
                )
            }) {
                continue;
            }
            let tokens = text
                .lines()
                .find_map(|line| line.strip_prefix("tokens: "))
                .unwrap_or_else(|| panic!("{}: no tokens line", path.display()));
            let tokens: Vec<String> = serde_yaml::from_str(tokens).unwrap();
            shipped.push(tokens);
        }
    }
    shipped.sort();
    let mut named: Vec<Vec<String>> = PACKAGE_ONLY_VERBS.iter().map(|verb| args(verb)).collect();
    named.sort();
    assert_eq!(named, shipped);
}
