//! With no node, the CLI runs command items from the installed package: a
//! signed item that declares `resolve: package` runs with no node snapshot, a
//! tampered item is refused naming it, an item that does not declare it is
//! refused as needing a node, and the only app-root access is the one probe
//! for `<app_root>/.ryeos/node`.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use lillux::crypto::Ed25519SigningKey;
use ryeos_cli::error::CliError;
use ryeos_cli::help_source::{HelpSource, PackageCommands, load_package_commands};
use ryeos_cli::package_dispatch::{
    BootstrapHandler, CommandContext, NodePresence, PackageReads, dispatch_before_node, node_dir,
    node_presence, run_without_node,
};
use ryeos_cli::tty::Console;
use ryeos_runtime::CommandDef;
use serde_json::{Value, json};

fn key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[7u8; 32])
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

fn local_handler(tokens: &str, package: bool) -> String {
    let resolve = if package { "package" } else { "node" };
    let availability = if package { "  availability: any\n" } else { "" };
    format!(
        "tokens: [{tokens}]\ndescription: Demo\ndispatch:\n  kind: local_handler\n  handler: probe\n  resolve: {resolve}\n{availability}"
    )
}

/// An install with four signed items and one tampered one.
fn share() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let signer = key();
    write(
        &root.join(".ryeos").join("PUBLISHER_TRUST.toml"),
        &trust_text(&signer),
    );
    let commands = root.join("demo/.ryeos/node/commands");
    let sign = |body: &str| lillux::signature::sign_content(body, &signer, "#", None);
    write(
        &commands.join("demo-boot.yaml"),
        &sign(&local_handler("demo, boot", true)),
    );
    write(
        &commands.join("demo-later.yaml"),
        &sign(&local_handler("demo, later", false)),
    );
    write(
        &commands.join("demo-run.yaml"),
        &sign(
            "tokens: [demo, run]\ndescription: Demo\ndispatch:\n  kind: execute_ref\n  execute: tool:demo/run\n",
        ),
    );
    write(
        &commands.join("demo-other.yaml"),
        &sign(&local_handler("demo, other", true).replace("probe", "not_a_bootstrap_handler")),
    );
    let tampered = sign(&local_handler("demo, bad", true)).replace("Demo", "Changed");
    write(&commands.join("demo-bad.yaml"), &tampered);
    dir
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

/// Counted only by the fail-closed test, so tests running beside it cannot
/// move it.
static FAIL_CLOSED_RUNS: AtomicUsize = AtomicUsize::new(0);

fn fail_closed_probe(
    _: &CommandDef,
    _: &[String],
    _: &CommandContext<'_>,
    _: &Console,
) -> Result<Value, CliError> {
    FAIL_CLOSED_RUNS.fetch_add(1, Ordering::SeqCst);
    Ok(Value::Null)
}

const FAIL_CLOSED_HANDLERS: &[BootstrapHandler] = &[BootstrapHandler {
    name: "probe",
    run: fail_closed_probe,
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

/// Every path the no-node path asks the file system about.
#[derive(Default)]
struct Recorder {
    paths: RefCell<Vec<PathBuf>>,
}

impl PackageReads for Recorder {
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<std::fs::Metadata> {
        self.paths.borrow_mut().push(path.to_path_buf());
        std::fs::symlink_metadata(path)
    }
}

#[test]
fn a_signed_bootstrap_item_runs_with_no_node() {
    let share = share();
    let package = load_package_commands(share.path());
    let result = run_without_node(
        &args(&["demo", "boot", "x"]),
        &package,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap()
    .expect("the item answers");
    assert_eq!(result, json!({ "ran": "demo-boot", "tail": ["x"] }));
}

#[test]
fn a_tampered_item_is_refused_naming_it_not_skipped() {
    let share = share();
    let package = load_package_commands(share.path());
    assert!(package.refused.iter().any(|item| item.name == "demo-bad"));
    let error = run_without_node(
        &args(&["demo", "bad"]),
        &package,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err();
    match &error {
        CliError::CommandItemUnverified { item, .. } => assert_eq!(item, "demo-bad"),
        other => panic!("expected CommandItemUnverified, got {other:?}"),
    }
    assert_eq!(error.code(), "command_item_unverified");
}

#[test]
fn an_item_not_declaring_bootstrap_needs_a_node() {
    let share = share();
    let package = load_package_commands(share.path());
    for (words, name) in [
        (&["demo", "later"][..], "demo-later"),
        (&["demo", "run"][..], "demo-run"),
    ] {
        let error =
            run_without_node(&args(words), &package, HANDLERS, &context(), &console()).unwrap_err();
        match &error {
            CliError::CommandNeedsNode { item } => assert_eq!(item, name),
            other => panic!("expected CommandNeedsNode for {name}, got {other:?}"),
        }
        assert_eq!(error.code(), "command_needs_node");
    }
    // An item naming a handler this binary lacks is refused as not built.
    let error = run_without_node(
        &args(&["demo", "other"]),
        &package,
        HANDLERS,
        &context(),
        &console(),
    )
    .unwrap_err();
    match &error {
        CliError::CommandHandlerNotBuilt { item, handler } => {
            assert_eq!(item, "demo-other");
            assert_eq!(handler, "not_a_bootstrap_handler");
        }
        other => panic!("expected CommandHandlerNotBuilt for demo-other, got {other:?}"),
    }
    assert_eq!(error.code(), "command_handler_not_built");
}

#[test]
fn with_no_package_only_built_in_help_answers() {
    let empty = tempfile::tempdir().unwrap();
    let package = load_package_commands(empty.path());
    assert_eq!(package.source, HelpSource::BuiltinOnly);
    assert!(
        run_without_node(
            &args(&["demo", "boot"]),
            &package,
            HANDLERS,
            &context(),
            &console()
        )
        .unwrap()
        .is_none()
    );
    let share = share();
    let package = load_package_commands(share.path());
    assert!(
        run_without_node(
            &args(&["nothing", "here"]),
            &package,
            HANDLERS,
            &context(),
            &console()
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn with_no_node_the_only_app_root_access_is_the_node_probe() {
    let share = share();
    let home = tempfile::tempdir().unwrap();
    let app_root = home.path().join("app");
    let recorder = Recorder::default();
    let result = dispatch_before_node(
        &app_root,
        None,
        &args(&["demo", "boot"]),
        &|| load_package_commands(share.path()),
        &recorder,
        HANDLERS,
        &console(),
    )
    .unwrap();
    assert_eq!(result, Some(json!({ "ran": "demo-boot", "tail": [] })));
    assert_eq!(recorder.paths.into_inner(), vec![node_dir(&app_root)]);
    assert!(!app_root.exists(), "the no-node path created the app root");
}

#[test]
fn a_present_node_whose_config_does_not_verify_is_refused_and_no_item_runs() {
    let share = share();
    let home = tempfile::tempdir().unwrap();
    let app_root = home.path().join("app");
    write(
        &node_dir(&app_root).join("config").join("node.yaml"),
        "# ryeos:signed:tampered\nnot: verified\n",
    );
    let package_reads = std::cell::Cell::new(0);
    let recorder = Recorder::default();
    let result = dispatch_before_node(
        &app_root,
        None,
        &args(&["demo", "boot"]),
        &|| {
            package_reads.set(package_reads.get() + 1);
            load_package_commands(share.path())
        },
        &recorder,
        FAIL_CLOSED_HANDLERS,
        &console(),
    )
    .unwrap();
    assert!(
        result.is_none(),
        "a present node leaves dispatch to the node"
    );
    assert_eq!(
        package_reads.get(),
        0,
        "the package was read with a node present"
    );
    assert_eq!(
        FAIL_CLOSED_RUNS.load(Ordering::SeqCst),
        0,
        "the bootstrap handler ran"
    );
    assert_eq!(
        node_presence(&app_root, &recorder).unwrap(),
        NodePresence::Present
    );
    // The node path the dispatcher takes next refuses the config.
    assert!(ryeos_cli::node_descriptors::load_verified_snapshot(&app_root).is_err());
}

#[test]
fn a_probe_error_other_than_not_found_is_refused() {
    struct Denied;
    impl PackageReads for Denied {
        fn symlink_metadata(&self, _: &Path) -> std::io::Result<std::fs::Metadata> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    }
    let home = tempfile::tempdir().unwrap();
    let ran = dispatch_before_node(
        home.path(),
        None,
        &args(&["demo", "boot"]),
        &|| PackageCommands {
            verified: Vec::new(),
            refused: Vec::new(),
            source: HelpSource::BuiltinOnly,
            install_publisher: None,
            signers: Default::default(),
        },
        &Denied,
        HANDLERS,
        &console(),
    );
    assert!(matches!(ran, Err(CliError::Local { .. })));
}
