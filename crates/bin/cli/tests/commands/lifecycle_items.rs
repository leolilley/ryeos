//! The lifecycle verbs moved into command items: an item says whether it
//! needs a node, a package item that does not say is refused at load, and a
//! verb's default is its signed item's, so a planted item with another
//! default changes what the verb does with no rebuild.

use std::path::Path;

use lillux::crypto::Ed25519SigningKey;
use ryeos_cli::error::CliError;
use ryeos_cli::help_source::load_package_commands;
use ryeos_cli::package_dispatch::{
    BOOTSTRAP_HANDLERS, BootstrapHandler, CommandContext, NodePresence, run_package_resolved,
};
use ryeos_cli::tty::Console;
use ryeos_runtime::CommandDef;
use serde_json::{Value, json};

fn key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[12u8; 32])
}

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
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// An install at `share` holding `items` (file name, unsigned body), each
/// signed by the install's own publisher.
fn install(share: &Path, items: &[(&str, String)]) {
    write(
        &share.join(".ryeos").join("PUBLISHER_TRUST.toml"),
        &trust_text(&key()),
    );
    let commands = share.join("core/.ryeos/node/commands");
    for (name, body) in items {
        write(
            &commands.join(name),
            &lillux::signature::sign_content(body, &key(), "#", None),
        );
    }
}

fn item(tokens: &str, handler: &str, extra: &str) -> String {
    format!(
        "tokens: [{tokens}]\ndescription: Demo\ndispatch:\n  kind: local_handler\n  handler: {handler}\n  resolve: package\n{extra}"
    )
}

fn probe(
    command: &CommandDef,
    _: &[String],
    _: &CommandContext<'_>,
    _: &Console,
) -> Result<Value, CliError> {
    Ok(json!({ "ran": command.name }))
}

const PROBE: &[BootstrapHandler] = &[BootstrapHandler {
    name: "probe",
    run: probe,
    install_publisher_only: false,
    check_settings: |_| Ok(()),
}];

fn context() -> CommandContext<'static> {
    CommandContext::new(Path::new("/nonexistent/app-root"), None)
}

fn console() -> Console {
    Console::detect(true)
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

#[test]
fn a_package_item_that_declares_no_availability_is_refused_at_load() {
    let share = tempfile::tempdir().unwrap();
    install(
        share.path(),
        &[
            ("demo-bare.yaml", item("demo, bare", "probe", "")),
            (
                "demo-any.yaml",
                item("demo, any", "probe", "  availability: any\n"),
            ),
        ],
    );
    let package = load_package_commands(share.path());
    for presence in [NodePresence::Absent, NodePresence::Present] {
        let error = run_package_resolved(
            &args(&["demo", "bare"]),
            &package,
            presence,
            PROBE,
            &context(),
            &console(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "command_item_availability_missing", "{error}");
        assert!(error.to_string().contains("demo-bare"), "{error}");
        // The other items of the package still load and run.
        let ran = run_package_resolved(
            &args(&["demo", "any"]),
            &package,
            presence,
            PROBE,
            &context(),
            &console(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(ran["ran"], "demo-any");
    }
}

#[test]
fn an_item_that_needs_a_node_is_refused_with_none_before_its_handler_runs() {
    let share = tempfile::tempdir().unwrap();
    install(
        share.path(),
        &[(
            "demo-node.yaml",
            item("demo, node", "probe", "  availability: node\n"),
        )],
    );
    let package = load_package_commands(share.path());
    let error = run_package_resolved(
        &args(&["demo", "node"]),
        &package,
        NodePresence::Absent,
        PROBE,
        &context(),
        &console(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "command_needs_node", "{error}");
    assert!(error.to_string().contains("demo-node"), "{error}");
    let ran = run_package_resolved(
        &args(&["demo", "node"]),
        &package,
        NodePresence::Present,
        PROBE,
        &context(),
        &console(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(ran["ran"], "demo-node");
}

#[test]
fn an_item_naming_a_handler_this_binary_lacks_is_refused_as_not_built() {
    let share = tempfile::tempdir().unwrap();
    install(
        share.path(),
        &[(
            "demo-unbuilt.yaml",
            item("demo, unbuilt", "not_built_here", "  availability: any\n"),
        )],
    );
    let package = load_package_commands(share.path());
    for presence in [NodePresence::Absent, NodePresence::Present] {
        let error = run_package_resolved(
            &args(&["demo", "unbuilt"]),
            &package,
            presence,
            PROBE,
            &context(),
            &console(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "command_handler_not_built", "{error}");
        assert!(error.to_string().contains("demo-unbuilt"), "{error}");
        assert!(error.to_string().contains("not_built_here"), "{error}");
    }
}

/// A policy-apply item planted with `source_max_bytes`, and a node directory
/// so the item's availability holds.
fn policy_apply(root: &Path, settings: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let share = tempfile::tempdir().unwrap();
    install(
        share.path(),
        &[(
            "node-policy-apply.yaml",
            item(
                "node, policy-apply",
                "lifecycle_node_policy_apply",
                &format!("  availability: node\n{settings}"),
            ),
        )],
    );
    let app_root = root.join("app");
    std::fs::create_dir_all(app_root.join(".ryeos/node")).unwrap();
    (share, app_root)
}

fn apply(share: &Path, app_root: &Path, source: &Path) -> CliError {
    run_package_resolved(
        &args(&[
            "node",
            "policy-apply",
            "ui_browser_sessions",
            &source.display().to_string(),
            "--app-root",
            &app_root.display().to_string(),
        ]),
        &load_package_commands(share),
        NodePresence::Present,
        BOOTSTRAP_HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err()
}

#[test]
fn the_policy_source_bound_follows_the_planted_item() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("policy.yaml");
    std::fs::write(&source, "max_art_grants: 300\n").unwrap();
    let size = std::fs::metadata(&source).unwrap().len();

    let (share, app_root) = policy_apply(
        root.path(),
        &format!("  settings:\n    source_max_bytes: {}\n", size - 1),
    );
    let error = apply(share.path(), &app_root, &source);
    assert_eq!(error.code(), "policy_source_over_bound", "{error}");
    let CliError::Refused(refused) = &error else {
        panic!("not a coded refusal: {error:?}");
    };
    assert_eq!(
        refused.details(),
        Some(&json!({"field": "source_max_bytes", "limit": size - 1, "size": size}))
    );

    // The same source under an item with a larger bound gets past it: the
    // command fails later, on the empty node, for another reason.
    let (share, app_root) = policy_apply(
        root.path(),
        &format!("  settings:\n    source_max_bytes: {size}\n"),
    );
    let error = apply(share.path(), &app_root, &source);
    assert_ne!(error.code(), "policy_source_over_bound", "{error}");
}

#[test]
fn a_policy_apply_item_missing_its_bound_is_refused_before_the_command_is_read() {
    let root = tempfile::tempdir().unwrap();
    for (settings, code) in [
        ("", "command_item_setting_missing"),
        (
            "  settings:\n    source_max_bytes: 0\n",
            "command_item_setting_invalid",
        ),
    ] {
        let (share, app_root) = policy_apply(root.path(), settings);
        // No section or source: the handler's own parse would refuse this
        // too, but the item is refused first.
        let error = run_package_resolved(
            &args(&[
                "node",
                "policy-apply",
                "--app-root",
                &app_root.display().to_string(),
            ]),
            &load_package_commands(share.path()),
            NodePresence::Present,
            BOOTSTRAP_HANDLERS,
            &context(),
            &console(),
        )
        .unwrap_err();
        assert_eq!(error.code(), code, "{settings:?}: {error}");
        assert!(error.to_string().contains("source_max_bytes"), "{error}");
    }
}

/// The built binary laid out as an install: `<prefix>/bin/ryeos` beside
/// `<prefix>/share/ryeos` holding `items`.
fn installed_binary(root: &Path, items: &[(&str, String)]) -> std::path::PathBuf {
    let prefix = root.join("prefix");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    let binary = prefix.join("bin/ryeos");
    let built = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ryeos"));
    if std::fs::hard_link(&built, &binary).is_err() {
        std::fs::copy(&built, &binary).unwrap();
    }
    install(&prefix.join("share/ryeos"), items);
    binary
}

/// A verb that needs a node finds it where its own `--app-root` names it,
/// with no `RYEOS_APP_ROOT` set, as it did when it was a built-in.
#[test]
fn a_node_verb_finds_its_node_by_its_own_app_root_flag() {
    let root = tempfile::tempdir().unwrap();
    let binary = installed_binary(
        root.path(),
        &[(
            "node-policy-apply.yaml",
            item(
                "node, policy-apply",
                "lifecycle_node_policy_apply",
                "  availability: node\n  settings:\n    source_max_bytes: 262144\n",
            ),
        )],
    );
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let app = root.path().join("app");
    std::fs::create_dir_all(app.join(".ryeos/node")).unwrap();
    let missing = root.path().join("missing-policy.yaml");
    let output = std::process::Command::new(&binary)
        .args([
            "node",
            "policy-apply",
            "external_content",
            missing.to_str().unwrap(),
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", std::env::temp_dir())
        .env("HOME", &home)
        .env("RYEOS_TTY", "never")
        .current_dir(&home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim_end()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        value["error"]["code"], "policy_source_unreadable",
        "the verb reached its handler for the node its flag names: {value}"
    );
}

/// The verb's own `--app-root` wins over a set `RYEOS_APP_ROOT` that names
/// another directory, as the built-in verbs read it.
#[test]
fn a_node_verb_app_root_flag_wins_over_the_environment() {
    let root = tempfile::tempdir().unwrap();
    let binary = installed_binary(
        root.path(),
        &[(
            "node-policy-apply.yaml",
            item(
                "node, policy-apply",
                "lifecycle_node_policy_apply",
                "  availability: node\n  settings:\n    source_max_bytes: 262144\n",
            ),
        )],
    );
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let app = root.path().join("app");
    std::fs::create_dir_all(app.join(".ryeos/node")).unwrap();
    // The environment names a readable directory that holds no node.
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let missing = root.path().join("missing-policy.yaml");
    let run = |flag: Option<&Path>| {
        let mut command = std::process::Command::new(&binary);
        command.args([
            "node",
            "policy-apply",
            "external_content",
            missing.to_str().unwrap(),
        ]);
        if let Some(flag) = flag {
            command.args(["--app-root", flag.to_str().unwrap()]);
        }
        let output = command
            .arg("--json")
            .env_clear()
            .env("RYEOS_APP_ROOT", &elsewhere)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", std::env::temp_dir())
            .env("HOME", &home)
            .env("RYEOS_TTY", "never")
            .current_dir(&home)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        serde_json::from_str::<Value>(stdout.trim_end()).unwrap_or_else(|error| {
            panic!(
                "{error}: {stdout}; stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    };
    assert_eq!(
        run(Some(&app))["error"]["code"],
        "policy_source_unreadable",
        "the flag's node is used, not the environment's directory"
    );
    assert_eq!(
        run(None)["error"]["code"],
        "command_needs_node",
        "with no flag the environment's directory is used, and it holds no node"
    );
}

#[test]
fn node_policy_apply_reports_its_unreadable_source_code() {
    let root = tempfile::tempdir().unwrap();
    let binary = installed_binary(
        root.path(),
        &[(
            "node-policy-apply.yaml",
            item(
                "node, policy-apply",
                "lifecycle_node_policy_apply",
                "  availability: node\n  settings:\n    source_max_bytes: 262144\n",
            ),
        )],
    );
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let app = root.path().join("app");
    std::fs::create_dir_all(app.join(".ryeos/node")).unwrap();
    let missing = root.path().join("missing-policy.yaml");
    let output = std::process::Command::new(&binary)
        .args([
            "node",
            "policy-apply",
            "external_content",
            missing.to_str().unwrap(),
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ])
        .env_clear()
        .env("RYEOS_APP_ROOT", &app)
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", std::env::temp_dir())
        .env("HOME", &home)
        .env("RYEOS_TTY", "never")
        .current_dir(&home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim_end()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        value["error"]["code"], "policy_source_unreadable",
        "{value}"
    );
    assert_eq!(
        value["error"]["fix"],
        "check that the policy source names a readable file, then retry"
    );
}

#[test]
fn node_upgrade_reports_its_typed_refusal_code() {
    let root = tempfile::tempdir().unwrap();
    let binary = installed_binary(
        root.path(),
        &[(
            "node-upgrade.yaml",
            item(
                "node, upgrade",
                "lifecycle_node_upgrade",
                "  availability: any\n",
            ),
        )],
    );
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let app = root.path().join("app");
    let source = root.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    let output = std::process::Command::new(&binary)
        .args([
            "node",
            "upgrade",
            "--source",
            source.to_str().unwrap(),
            "--app-root",
            app.to_str().unwrap(),
            "--json",
        ])
        .env_clear()
        .env("RYEOS_APP_ROOT", &app)
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", std::env::temp_dir())
        .env("HOME", &home)
        .env("RYEOS_TTY", "never")
        .current_dir(&home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim_end()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        value["error"]["code"], "upgrade_node_not_initialized",
        "{value}"
    );
    assert!(
        value["error"]["fix"]
            .as_str()
            .unwrap()
            .contains("a new node needs `ryeos init`"),
        "{value}"
    );
}

#[test]
fn bundle_resign_reports_its_typed_refusal_code() {
    let root = tempfile::tempdir().unwrap();
    let binary = installed_binary(
        root.path(),
        &[(
            "bundle-resign.yaml",
            item(
                "bundle, resign",
                "lifecycle_bundle_resign",
                "  availability: any\n",
            ),
        )],
    );
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let output = std::process::Command::new(&binary)
        .args([
            "bundle",
            "resign",
            "--source",
            home.to_str().unwrap(),
            "--signing-key",
            home.join("key").to_str().unwrap(),
            "--fingerprint",
            "not-hex",
            "--json",
        ])
        .env_clear()
        .env("RYEOS_APP_ROOT", root.path().join("app"))
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", std::env::temp_dir())
        .env("HOME", &home)
        .env("RYEOS_TTY", "never")
        .current_dir(&home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim_end()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        value["error"]["code"], "bundle_resign_registry_root_required",
        "{value}"
    );
}

/// A probe that answers with the global `--project` its context carries.
fn project_probe(
    command: &CommandDef,
    _: &[String],
    context: &CommandContext<'_>,
    _: &Console,
) -> Result<Value, CliError> {
    Ok(json!({
        "ran": command.name,
        "project": context.project().map(|project| project.display().to_string()),
    }))
}

#[test]
fn the_global_project_written_before_the_verb_reaches_the_handler() {
    let share = tempfile::tempdir().unwrap();
    install(
        share.path(),
        &[(
            "external-content-product-publish.yaml",
            item(
                "external-content, product, publish",
                "project_probe",
                "  availability: node\n",
            ),
        )],
    );
    let handlers = [BootstrapHandler {
        name: "project_probe",
        run: project_probe,
        install_publisher_only: false,
        check_settings: |_| Ok(()),
    }];
    let project = Path::new("/work/acme");
    let ran = run_package_resolved(
        &args(&[
            "external-content",
            "product",
            "publish",
            "graph:x",
            "runtime",
        ]),
        &load_package_commands(share.path()),
        NodePresence::Present,
        &handlers,
        &CommandContext::new(Path::new("/nonexistent/app-root"), Some(project)),
        &console(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(ran["ran"], "external-content-product-publish");
    assert_eq!(ran["project"], "/work/acme");
}

#[test]
fn a_client_composite_needs_a_node_and_reads_its_config_through_the_context() {
    let root = tempfile::tempdir().unwrap();
    let share = root.path().join("share");
    install(
        &share,
        &[(
            "codex-login-device.yaml",
            item(
                "codex, login, device",
                "lifecycle_codex_login_device",
                "  availability: node\n",
            ),
        )],
    );
    let package = load_package_commands(&share);
    let command = args(&["codex", "login", "device", "personal"]);
    let error = run_package_resolved(
        &command,
        &package,
        NodePresence::Absent,
        BOOTSTRAP_HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "command_needs_node", "{error}");
    // With a node directory but no verified config, the context's one load
    // refuses as the rest of dispatch does, before the composite runs.
    let app_root = root.path().join("app");
    std::fs::create_dir_all(app_root.join(".ryeos/node")).unwrap();
    let error = run_package_resolved(
        &command,
        &package,
        NodePresence::Present,
        BOOTSTRAP_HANDLERS,
        &CommandContext::new(&app_root, None),
        &console(),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("load verified node config"),
        "{error}"
    );
}

/// A seal item planted with `settings`; the seal reads no node.
fn seal_share(root: &Path, settings: &str) -> std::path::PathBuf {
    let share = root.join(format!("share-{}", settings.len()));
    install(
        &share,
        &[(
            "bundle-seal.yaml",
            item(
                "bundle, seal",
                "lifecycle_bundle_seal",
                &format!("  availability: any\n{settings}"),
            ),
        )],
    );
    share
}

fn seal(share: &Path, root: &Path, extra: &[&str]) -> CliError {
    let trust_out = root.join("PUBLISHER_TRUST.toml");
    let source = root.join("source");
    let profile = root.join("profile.yaml");
    let mut words = vec![
        "bundle".to_owned(),
        "seal".to_owned(),
        "--source".to_owned(),
        source.display().to_string(),
        "--profile".to_owned(),
        profile.display().to_string(),
        "--trust-out".to_owned(),
        trust_out.display().to_string(),
    ];
    words.extend(extra.iter().map(|word| (*word).to_owned()));
    run_package_resolved(
        &words,
        &load_package_commands(share),
        NodePresence::Absent,
        BOOTSTRAP_HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err()
}

#[test]
fn the_owner_a_seal_writes_follows_the_planted_item() {
    let root = tempfile::tempdir().unwrap();
    // The trust document already exists, so a seal whose owner passes
    // stops there, before anything is signed.
    std::fs::write(root.path().join("PUBLISHER_TRUST.toml"), b"existing").unwrap();
    let good = seal_share(root.path(), "  settings:\n    owner: lab-seed\n");
    let error = seal(&good, root.path(), &[]);
    assert!(
        error.to_string().contains("bundle_seal_trust_out_exists"),
        "{error}"
    );
    // A planted owner the trust document cannot hold is the seal's own
    // refusal: the verb read the item's owner.
    let bad = seal_share(root.path(), "  settings:\n    owner: 'bad\"owner'\n");
    let error = seal(&bad, root.path(), &[]);
    assert!(
        error.to_string().contains("bundle_seal_owner_invalid"),
        "{error}"
    );
    // An owner the command names wins over the item's.
    let error = seal(&bad, root.path(), &["--owner", "mine"]);
    assert!(
        error.to_string().contains("bundle_seal_trust_out_exists"),
        "{error}"
    );
    // An item with no owner is refused before the seal runs.
    let none = seal_share(root.path(), "");
    let error = seal(&none, root.path(), &["--owner", "mine"]);
    assert_eq!(error.code(), "command_item_setting_missing", "{error}");
}
