//! Source guard: the operator key is loaded only by the operator's own CLI
//! process, and the signing code never reads a key path.
//!
//! The signing entry points take the key as a parameter. The one place that
//! resolves it is the CLI's client key selector, and the sites that call it are
//! pinned here by exact path and line, so adding or moving one fails this test
//! until it is reviewed. This is defence in depth: it keeps signing out of tool
//! items, threads and subprocesses, and does not hide a readable key file from
//! a process of the same OS user on a host whose jobs are not enclosed.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Every `(workspace-relative path, 1-based line)` in `files` whose line holds
/// `needle`. Whole files are read.
fn sites(root: &Path, files: &[PathBuf], needle: &str) -> Vec<(String, usize)> {
    let mut found = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(file).unwrap();
        for (index, line) in text.lines().enumerate() {
            if line.contains(needle) {
                let relative = file.strip_prefix(root).unwrap().to_string_lossy();
                found.push((relative.into_owned(), index + 1));
            }
        }
    }
    found.sort();
    found
}

fn crate_files(root: &Path, relative: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    rust_files(&root.join(relative), &mut files);
    files
}

#[test]
fn only_the_cli_loads_the_operator_signing_key() {
    let root = workspace_root();
    let loader = ["load_operator", "signing_key"].join("_");

    let mut all = Vec::new();
    rust_files(&root.join("crates"), &mut all);
    let cli_root = root.join("crates/bin/cli");
    let (cli, outside): (Vec<PathBuf>, Vec<PathBuf>) = all
        .into_iter()
        .partition(|path| path.starts_with(&cli_root));

    assert_eq!(
        sites(&root, &outside, &loader),
        Vec::<(String, usize)>::new(),
        "no file outside crates/bin/cli may load the operator signing key"
    );

    let expected: Vec<(String, usize)> = [
        ("crates/bin/cli/src/client_handlers.rs", 430),
        ("crates/bin/cli/src/client_handlers.rs", 787),
        ("crates/bin/cli/src/client_handlers.rs", 861),
        ("crates/bin/cli/src/client_handlers.rs", 892),
        ("crates/bin/cli/src/client_handlers.rs", 937),
        ("crates/bin/cli/src/client_key.rs", 63),
        // `ryeos node host-setup`: the operator signs the recorded
        // `host_resources` node-space edit in its own CLI process.
        ("crates/bin/cli/src/lifecycle_commands/host_setup.rs", 287),
        // `ryeos node sign-edit`: the operator signs a node-space edit with
        // the key it selects, in its own CLI process.
        ("crates/bin/cli/src/node_sign_edit.rs", 44),
    ]
    .iter()
    .map(|(path, line)| ((*path).to_owned(), *line))
    .collect();
    assert_eq!(
        sites(&root, &cli, &loader),
        expected,
        "the CLI sites that load the operator signing key changed; review them, then update the pin"
    );
}

#[test]
fn core_tools_names_the_operator_key_file_only_in_test_data() {
    let root = workspace_root();
    let files = crate_files(&root, "crates/tools/core-tools/src");
    let needle = ["operator", "signing", "private_key.pem"].join("/");
    let expected: Vec<(String, usize)> = [
        ("crates/tools/core-tools/src/actions/runtime_owned.rs", 84),
        ("crates/tools/core-tools/src/test_support.rs", 70),
        ("crates/tools/core-tools/src/test_support.rs", 78),
    ]
    .iter()
    .map(|(path, line)| ((*path).to_owned(), *line))
    .collect();
    assert_eq!(sites(&root, &files, &needle), expected);

    // The signing code takes its key from the caller; it never builds a key
    // path itself.
    let signing: Vec<PathBuf> = [
        "sign.rs",
        "sign_bundle.rs",
        "content_pin.rs",
        "revision.rs",
        "endorse.rs",
    ]
    .iter()
    .map(|name| root.join("crates/tools/core-tools/src/actions").join(name))
    .collect();
    assert_eq!(
        sites(&root, &signing, "operator_signing_key_path"),
        Vec::<(String, usize)>::new()
    );
}

#[test]
fn no_core_tool_or_service_item_runs_a_signing_subcommand() {
    let root = workspace_root();
    let mut stack = vec![root.join("bundles/core/.ryeos")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                assert!(
                    !path.ends_with("tools/ryeos/core/sign.yaml")
                        && !path.ends_with("tools/ryeos/core/bundle/sign.yaml")
                        && !path.ends_with("services/bundle/sign.yaml"),
                    "{} must stay removed",
                    path.display()
                );
                let in_tools = path.starts_with(root.join("bundles/core/.ryeos/tools"))
                    || path.starts_with(root.join("bundles/core/.ryeos/services"));
                if in_tools {
                    assert!(
                        !text.contains("bundle-sign"),
                        "{} runs a signing subcommand of ryeos-core-tools",
                        path.display()
                    );
                }
            }
        }
    }
}
