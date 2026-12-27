use super::*;
use crate::help_source::PackageCommands;
use std::cell::Cell;

fn words(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|token| (*token).to_owned()).collect()
}

/// A shipped command item, read as the node's loader reads it.
fn shipped(file: &str) -> ryeos_runtime::CommandDef {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/core/.ryeos/node/commands")
        .join(file);
    let source = std::fs::read_to_string(&path).unwrap();
    serde_yaml::from_str(&source).unwrap()
}

fn group(tokens: &[&str]) -> ryeos_runtime::CommandDef {
    let mut command = shipped("admission-claim.yaml");
    command.name = tokens.join("-");
    command.tokens = words(tokens);
    command.aliases = Vec::new();
    command.dispatch = ryeos_runtime::CommandDispatch::Group;
    command
}

/// A node snapshot holding one node command, one package item and a group.
fn healthy() -> NodeConfigSnapshot {
    NodeConfigSnapshot {
        stale_bindings: Vec::new(),
        unadmitted_commands: vec![ryeos_app::node_config::UnadmittedCommand {
            bundle: "core".into(),
            item: "status".into(),
            tokens: words(&["status"]),
            required_caps: Vec::new(),
            file: "status.yaml".into(),
            digest: "d".into(),
        }],
        external_execution: Vec::new(),
        runtime_snapshot_production: Vec::new(),
        guest_runtime_materialization: Vec::new(),
        runtime_snapshot_qualification: Vec::new(),
        bundles: Vec::new(),
        routes: Vec::new(),
        commands: vec![
            shipped("admission-claim.yaml"),
            shipped("bundle-seal.yaml"),
            group(&["node"]),
        ],
    }
}

/// Reads that find a node, or none, under any app root.
struct Node(bool);

impl PackageReads for Node {
    fn symlink_metadata(&self, path: &Path) -> std::io::Result<std::fs::Metadata> {
        if self.0 {
            std::fs::symlink_metadata(std::env::temp_dir())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                path.display().to_string(),
            ))
        }
    }
}

fn check(
    command: &[&str],
    package: &PackageCommands,
    reads: &dyn PackageReads,
    load: &dyn Fn(&Path) -> anyhow::Result<NodeConfigSnapshot>,
) -> Result<(), CliError> {
    refuse_package_verb_without_install(
        &words(command),
        package,
        Some(Path::new("/nonexistent/share/ryeos")),
        Path::new("/nonexistent/app"),
        reads,
        load,
    )
}

fn package_not_found(result: Result<(), CliError>, command: &[&str]) -> String {
    let error = result.expect_err("refused");
    let CliError::Refused(refusal) = &error else {
        panic!("{command:?} was not a coded refusal: {error}");
    };
    assert_eq!(refusal.code(), PACKAGE_NOT_FOUND, "{command:?}");
    error.to_string()
}

#[test]
fn with_no_package_and_no_node_every_verb_but_help_is_refused_package_not_found() {
    let package = PackageCommands::builtin_only();
    let unread = |_: &Path| -> anyhow::Result<NodeConfigSnapshot> {
        panic!("no node: its config is not read")
    };
    check(&[], &package, &Node(false), &unread).expect("a bare `ryeos` is the binary's own");
    for command in [
        &["init"][..],
        &["start"],
        &["stop"],
        &["node", "host", "setup"],
        &["admission", "claim"],
        &["no-such-verb"],
    ] {
        let text = package_not_found(check(command, &package, &Node(false), &unread), command);
        assert!(text.contains("/nonexistent/share/ryeos"), "{text}");
    }
}

#[test]
fn with_no_package_a_healthy_node_runs_its_own_commands_and_refuses_a_package_verb() {
    let package = PackageCommands::builtin_only();
    let load = |_: &Path| Ok(healthy());
    for held in [
        &["admission", "claim"][..],
        &["admission", "claim", "extra"],
        &["node"],
        &["status"],
    ] {
        check(held, &package, &Node(true), &load)
            .unwrap_or_else(|error| panic!("{held:?} was refused: {error}"));
    }
    // A package item in the node's snapshot does not count, and a group
    // holds only itself.
    for command in [&["bundle", "seal"][..], &["node", "status"], &["init"]] {
        package_not_found(check(command, &package, &Node(true), &load), command);
    }
}

#[test]
fn with_no_package_a_damaged_node_answers_with_its_own_fault_and_names_the_missing_package() {
    let package = PackageCommands::builtin_only();
    let load = |_: &Path| -> anyhow::Result<NodeConfigSnapshot> {
        Err(anyhow::anyhow!(
            crate::error::CodedRefusal::new(
                "trust_node_identity_unavailable",
                "the node identity cannot be read".to_owned(),
                "repair the node",
                None,
            )
            .unwrap()
        ))
    };
    let error = check(&["init"], &package, &Node(true), &load).expect_err("refused");
    assert_eq!(error.code(), "trust_node_identity_unavailable");
    let text = error.to_string();
    assert!(text.contains(NO_PACKAGE_EITHER), "{text}");
    assert!(text.contains("the node identity cannot be read"), "{text}");
}

#[test]
fn with_a_package_installed_nothing_is_read_and_nothing_is_refused() {
    let mut package = PackageCommands::builtin_only();
    package.source = crate::help_source::HelpSource::Installed("/share/ryeos".into());
    let read = Cell::new(false);
    let load = |_: &Path| -> anyhow::Result<NodeConfigSnapshot> {
        read.set(true);
        Ok(healthy())
    };
    for command in [&["init"][..], &["no-such-verb"], &["node", "status"]] {
        check(command, &package, &Node(true), &load).unwrap();
    }
    assert!(!read.get());
}

/// The binary keeps no list of verbs and names no product verb.
#[test]
fn the_dispatch_keeps_no_verb_list_and_names_no_product_verb() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for file in ["package_dispatch.rs", "dispatcher.rs"] {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        let production = text.split("#[cfg(test)]").next().unwrap();
        assert!(!production.contains("PACKAGE_ONLY_VERBS"), "{file}");
        assert!(!production.to_lowercase().contains("codex"), "{file}");
    }
}
