//! Items that declare `resolve: package` answer from the installed package
//! with or without a node, before any node config loads: the package's item
//! wins over the node's registry, a tampered one is refused, their
//! `no_node_tokens` (a bare `ryeos` among them) count only with no node, and
//! the lifecycle handlers read their signed settings typed.

use std::path::{Path, PathBuf};
use std::process::Command;

use lillux::crypto::Ed25519SigningKey;
use ryeos_cli::error::CliError;
use ryeos_cli::help_source::load_package_commands;
use ryeos_cli::package_dispatch::{
    BOOTSTRAP_HANDLERS, BootstrapHandler, CommandContext, NodePresence, PackageReads,
    dispatch_before_node, dispatch_package_items, node_dir, run_package_resolved,
};
use ryeos_cli::tty::Console;
use ryeos_runtime::CommandDef;
use serde_json::{Value, json};

fn key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[11u8; 32])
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

fn sign(body: &str) -> String {
    lillux::signature::sign_content(body, &key(), "#", None)
}

/// An install at `share` holding `items` (file name, unsigned body), each
/// signed by the install's publisher.
fn install(share: &Path, items: &[(&str, String)]) {
    write(
        &share.join(".ryeos").join("PUBLISHER_TRUST.toml"),
        &trust_text(&key()),
    );
    let commands = share.join("core/.ryeos/node/commands");
    for (name, body) in items {
        write(&commands.join(name), &sign(body));
    }
}

fn item(tokens: &str, handler: &str, resolve: &str, extra: &str) -> String {
    let availability = if resolve == "package" && !extra.contains("availability:") {
        "  availability: any\n"
    } else {
        ""
    };
    format!(
        "tokens: [{tokens}]\ndescription: Demo\ndispatch:\n  kind: local_handler\n  handler: {handler}\n  resolve: {resolve}\n{availability}{extra}"
    )
}

fn probe(
    command: &CommandDef,
    tail: &[String],
    _: &CommandContext<'_>,
    _: &Console,
) -> Result<Value, CliError> {
    Ok(json!({ "ran": command.name, "tail": tail }))
}

const HANDLERS: &[BootstrapHandler] = &[BootstrapHandler {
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

struct FsOnly;

impl PackageReads for FsOnly {
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<std::fs::Metadata> {
        std::fs::symlink_metadata(path)
    }
}

/// An app root with a node whose config does not verify, and whose own
/// command registry holds a different `demo boot` item.
fn damaged_node(root: &Path) -> PathBuf {
    let app_root = root.join("app");
    write(
        &node_dir(&app_root).join("config").join("node.yaml"),
        "# ryeos:signed:tampered\nnot: verified\n",
    );
    write(
        &app_root.join(".ryeos/node/commands/demo-boot.yaml"),
        &sign(&item("demo, boot", "node_side", "node", "")),
    );
    app_root
}

fn package() -> tempfile::TempDir {
    let share = tempfile::tempdir().unwrap();
    install(
        share.path(),
        &[
            ("demo-boot.yaml", item("demo, boot", "probe", "package", "")),
            (
                "demo-first.yaml",
                item(
                    "demo, first",
                    "probe",
                    "package",
                    "  no_node_tokens:\n    - []\n    - [hello]\n",
                ),
            ),
            ("demo-later.yaml", item("demo, later", "probe", "node", "")),
        ],
    );
    share
}

#[test]
fn with_a_node_whose_config_does_not_verify_the_package_item_runs_and_wins() {
    let share = package();
    let home = tempfile::tempdir().unwrap();
    let app_root = damaged_node(home.path());
    let ran = dispatch_package_items(
        &app_root,
        None,
        &args(&["demo", "boot", "--flag"]),
        &|| load_package_commands(share.path()),
        &FsOnly,
        HANDLERS,
        &console(),
    )
    .unwrap();
    assert_eq!(ran, Some(json!({ "ran": "demo-boot", "tail": ["--flag"] })));
}

#[test]
fn with_a_node_an_item_that_resolves_from_the_node_is_left_to_it() {
    let share = package();
    let home = tempfile::tempdir().unwrap();
    let app_root = damaged_node(home.path());
    let ran = dispatch_package_items(
        &app_root,
        None,
        &args(&["demo", "later"]),
        &|| load_package_commands(share.path()),
        &FsOnly,
        HANDLERS,
        &console(),
    )
    .unwrap();
    assert_eq!(ran, None);
}

#[test]
fn a_bare_command_names_the_first_run_item_only_with_no_node() {
    let share = package();
    let package = load_package_commands(share.path());
    let with_none = run_package_resolved(
        &[],
        &package,
        NodePresence::Absent,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap();
    assert_eq!(with_none, Some(json!({ "ran": "demo-first", "tail": [] })));
    let alias = run_package_resolved(
        &args(&["hello", "x"]),
        &package,
        NodePresence::Absent,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap();
    assert_eq!(alias, Some(json!({ "ran": "demo-first", "tail": ["x"] })));
    for rest in [Vec::new(), args(&["hello"])] {
        let with_node = run_package_resolved(
            &rest,
            &package,
            NodePresence::Present,
            HANDLERS,
            &context(),
            &console(),
        )
        .unwrap();
        assert_eq!(
            with_node, None,
            "{rest:?} named an item with a node present"
        );
    }
    // The canonical tokens answer either way.
    let named = run_package_resolved(
        &args(&["demo", "first"]),
        &package,
        NodePresence::Present,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap();
    assert_eq!(named, Some(json!({ "ran": "demo-first", "tail": [] })));
}

#[test]
fn a_bare_command_with_no_node_goes_through_the_no_node_path_too() {
    let share = package();
    let home = tempfile::tempdir().unwrap();
    let app_root = home.path().join("app");
    let ran = dispatch_before_node(
        &app_root,
        None,
        &[],
        &|| load_package_commands(share.path()),
        &FsOnly,
        HANDLERS,
        &console(),
    )
    .unwrap();
    assert_eq!(ran, Some(json!({ "ran": "demo-first", "tail": [] })));
}

#[test]
fn a_tampered_package_item_is_refused_with_a_node_and_never_passed_on() {
    let share = package();
    let tampered = sign(&item("demo, stopping", "probe", "package", "")).replace("Demo", "Changed");
    write(
        &share
            .path()
            .join("core/.ryeos/node/commands/demo-stopping.yaml"),
        &tampered,
    );
    let tampered_node_item =
        sign(&item("demo, nodeish", "probe", "node", "")).replace("Demo", "Changed");
    write(
        &share
            .path()
            .join("core/.ryeos/node/commands/demo-nodeish.yaml"),
        &tampered_node_item,
    );
    let package = load_package_commands(share.path());
    let error = run_package_resolved(
        &args(&["demo", "stopping"]),
        &package,
        NodePresence::Present,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "command_item_unverified");
    assert!(error.to_string().contains("demo-stopping"), "{error}");
    // A tampered item the node resolves is the node registry's to refuse.
    let left = run_package_resolved(
        &args(&["demo", "nodeish"]),
        &package,
        NodePresence::Present,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap();
    assert_eq!(left, None);
}

#[test]
fn the_stop_handler_refuses_an_item_without_its_wait_or_with_one_out_of_range() {
    for (settings, code) in [
        ("", "command_item_setting_missing"),
        (
            "  settings:\n    timeout_secs: 0\n",
            "command_item_setting_invalid",
        ),
        (
            "  settings:\n    timeout_secs: 10\n    extra: 1\n",
            "command_item_setting_invalid",
        ),
    ] {
        let share = tempfile::tempdir().unwrap();
        install(
            share.path(),
            &[(
                "stop.yaml",
                item("stop", "lifecycle_stop", "package", settings),
            )],
        );
        let package = load_package_commands(share.path());
        let error = run_package_resolved(
            &args(&["stop"]),
            &package,
            NodePresence::Present,
            BOOTSTRAP_HANDLERS,
            &context(),
            &console(),
        )
        .unwrap_err();
        assert_eq!(error.code(), code, "{settings:?}: {error}");
        if code == "command_item_setting_missing" {
            assert!(error.to_string().contains("timeout_secs"), "{error}");
        }
    }
}

#[test]
fn the_init_handler_refuses_an_item_without_its_bundle_source_rule_or_with_an_unknown_one() {
    for (settings, code) in [
        ("", "command_item_setting_missing"),
        (
            "  settings:\n    profile: standard\n",
            "command_item_setting_missing",
        ),
        (
            "  settings:\n    profile: standard\n    bundle_source:\n      somewhere_else: x\n",
            "command_item_setting_invalid",
        ),
        (
            "  settings:\n    profile: standard\n    bundle_source:\n      beside_binary: ../escape\n",
            "command_item_setting_invalid",
        ),
        (
            "  settings:\n    profile: standard\n    bundle_source:\n      path: relative/tree\n",
            "command_item_setting_invalid",
        ),
    ] {
        let share = tempfile::tempdir().unwrap();
        install(
            share.path(),
            &[(
                "init.yaml",
                item("init", "lifecycle_init", "package", settings),
            )],
        );
        let package = load_package_commands(share.path());
        let error = run_package_resolved(
            &args(&["init"]),
            &package,
            NodePresence::Present,
            BOOTSTRAP_HANDLERS,
            &context(),
            &console(),
        )
        .unwrap_err();
        assert_eq!(error.code(), code, "{settings:?}: {error}");
        if code == "command_item_setting_missing" {
            let field = if settings.is_empty() {
                "`profile`"
            } else {
                "`bundle_source`"
            };
            assert!(error.to_string().contains(field), "{error}");
        }
    }
}

#[test]
fn the_shipped_lifecycle_items_resolve_from_the_package() {
    let commands = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join("bundles/core/.ryeos/node/commands");
    for (file, handler) in [
        ("init.yaml", "lifecycle_init"),
        ("start.yaml", "lifecycle_start"),
        ("stop.yaml", "lifecycle_stop"),
        ("node-host-setup.yaml", "lifecycle_node_host_setup"),
    ] {
        let text = std::fs::read_to_string(commands.join(file)).unwrap();
        let body: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        let dispatch = &body["dispatch"];
        assert_eq!(dispatch["kind"].as_str(), Some("local_handler"), "{file}");
        assert_eq!(dispatch["handler"].as_str(), Some(handler), "{file}");
        assert_eq!(dispatch["resolve"].as_str(), Some("package"), "{file}");
        assert!(
            BOOTSTRAP_HANDLERS.iter().any(|known| known.name == handler),
            "{handler}"
        );
    }
}

/// `ryeos stop` on a node whose config does not verify reaches the stop
/// item's handler instead of the dispatcher's refusal to load node config.
#[test]
fn stop_on_a_node_whose_config_does_not_verify_runs_through_the_stop_item() {
    let root = tempfile::tempdir().unwrap();
    let prefix = root.path().join("prefix");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    let binary = prefix.join("bin/ryeos");
    let built = PathBuf::from(env!("CARGO_BIN_EXE_ryeos"));
    if std::fs::hard_link(&built, &binary).is_err() {
        std::fs::copy(&built, &binary).unwrap();
    }
    install(
        &prefix.join("share/ryeos"),
        &[(
            "stop.yaml",
            item(
                "stop",
                "lifecycle_stop",
                "package",
                "  settings:\n    timeout_secs: 1\n",
            ),
        )],
    );
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let app_root = damaged_node(root.path());
    let output = Command::new(&binary)
        .arg("stop")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("RYEOS_TTY", "never")
        .env("TMPDIR", std::env::temp_dir())
        .env("RYEOS_APP_ROOT", &app_root)
        .current_dir(&home)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    // The stop verb itself answered, with its own refusal and fix.
    assert!(
        stderr.contains("ryeos stop failed")
            && stderr.contains("if the node is still running, retry `ryeos stop`"),
        "the stop item's handler did not run: {stderr}"
    );
    assert!(
        !stderr.contains("load verified node config"),
        "the dispatcher refused the config before the stop item ran: {stderr}"
    );
}

#[test]
fn a_lifecycle_handler_runs_only_for_an_item_the_install_publisher_signed() {
    // Another bundle brings its own publisher trust and signs an item that
    // names the stop handler: it verifies, but not under the install's own
    // publisher, so the handler refuses it.
    let share = tempfile::tempdir().unwrap();
    install(share.path(), &[]);
    let other = Ed25519SigningKey::from_seed(&[12u8; 32]);
    write(
        &share.path().join("other/.ryeos/PUBLISHER_TRUST.toml"),
        &trust_text(&other),
    );
    write(
        &share.path().join("other/.ryeos/node/commands/stop.yaml"),
        &lillux::signature::sign_content(
            &item(
                "stop",
                "lifecycle_stop",
                "package",
                "  settings:\n    timeout_secs: 10\n",
            ),
            &other,
            "#",
            None,
        ),
    );
    let package = load_package_commands(share.path());
    assert!(
        package
            .verified
            .iter()
            .any(|command| command.tokens == ["stop"]),
        "the other bundle's item verifies under its own trust"
    );
    let error = run_package_resolved(
        &args(&["stop"]),
        &package,
        NodePresence::Present,
        BOOTSTRAP_HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "command_item_unverified", "{error}");
    assert!(
        error
            .to_string()
            .contains("signed by the install's own publisher"),
        "{error}"
    );
}

#[test]
fn a_foreign_item_reusing_the_stop_items_name_is_refused_in_either_load_order() {
    let other = Ed25519SigningKey::from_seed(&[13u8; 32]);
    // Bundles load in name order: `aaa` before `core`, `zzz` after it.
    for bundle in ["aaa", "zzz"] {
        let share = tempfile::tempdir().unwrap();
        install(
            share.path(),
            &[(
                "stop.yaml",
                item(
                    "stop",
                    "lifecycle_stop",
                    "package",
                    "  settings:\n    timeout_secs: 10\n",
                ),
            )],
        );
        write(
            &share
                .path()
                .join(format!("{bundle}/.ryeos/PUBLISHER_TRUST.toml")),
            &trust_text(&other),
        );
        write(
            &share
                .path()
                .join(format!("{bundle}/.ryeos/node/commands/stop.yaml")),
            &lillux::signature::sign_content(
                &item(
                    "halt",
                    "lifecycle_stop",
                    "package",
                    "  settings:\n    timeout_secs: 10\n",
                ),
                &other,
                "#",
                None,
            ),
        );
        let package = load_package_commands(share.path());
        for words in [["halt"], ["stop"]] {
            let error = run_package_resolved(
                &args(&words),
                &package,
                NodePresence::Present,
                BOOTSTRAP_HANDLERS,
                &context(),
                &console(),
            )
            .unwrap_err();
            assert_eq!(
                error.code(),
                "command_item_name_duplicate",
                "{bundle} {words:?}: {error}"
            );
            let text = error.to_string();
            assert!(
                text.contains("core") && text.contains(bundle),
                "{bundle} {words:?}: {text}"
            );
        }
    }
}
