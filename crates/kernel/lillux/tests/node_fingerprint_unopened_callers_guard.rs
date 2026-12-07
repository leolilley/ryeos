// The node fingerprint read without opening the node key
// (`node_identity_fingerprint_unopened`) trusts the key file's clear header,
// cross-checked only with the node's public identity. A full substitution of
// both on a stopped node passes it, so it may only serve paths that report
// or refuse and never grant: every production caller is listed here by file
// and enclosing function, and a new one fails until it is classified. A
// caller that judges an item node-owned for a write, an install or a
// signature holds the opened key instead (`node_fingerprint_for_trust` in a
// process that established it, or `require_opened_is_node_key_file`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const READER: &str = "node_identity_fingerprint_unopened";

/// (repository-relative file, enclosing function) of every allowed caller.
const ALLOWED: &[(&str, &str)] = &[
    // REPORT-ONLY: the stopped-node doctor's host_access row.
    (
        "crates/bin/cli/src/lifecycle_commands.rs",
        "inspect_host_access",
    ),
    // REFUSE-ONLY: the offline host_access policy check refuses a grant that
    // names the node's own key; it admits nothing by the value.
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "check_host_access_signers",
    ),
    // REPORT-ONLY outside the daemon: the fallback of the trust read in a
    // process that never opened the node key (the CLI's pre-launch upgrade
    // check and node descriptors, tools). A marked daemon never reaches it.
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "node_fingerprint_for_trust",
    ),
    // REFUSE-ONLY: the start check compares the opened key with it.
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "verify_opened_node_identity",
    ),
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read crate directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == "tests" || name == "benches" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Test code the source text cannot mark as test-only.
fn is_test_code(relative: &str, function: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("test_support")
        || relative.contains("/test_support/")
        || function.ends_with("_for_tests")
        || function.starts_with("test_")
}

/// The name of the last `fn` declared before `offset`.
fn enclosing_function(text: &str, offset: usize) -> String {
    let before = &text[..offset];
    let Some(at) = before.rfind("fn ") else {
        return String::from("<no function>");
    };
    before[at + 3..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// The enclosing function of every call of the reader in `production`, a
/// whole-word use followed by `(` that is not its own definition.
fn calls_in(production: &str) -> Vec<String> {
    let bytes = production.as_bytes();
    let mut functions = Vec::new();
    for (offset, _) in production.match_indices(READER) {
        let end = offset + READER.len();
        let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
        if offset > 0 && word(bytes[offset - 1]) {
            continue;
        }
        if end < bytes.len() && word(bytes[end]) {
            continue;
        }
        if !production[end..].trim_start().starts_with('(') {
            continue;
        }
        if production[..offset].trim_end().ends_with("fn") {
            continue;
        }
        functions.push(enclosing_function(production, offset));
    }
    functions
}

fn found_callers(root: &Path) -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = BTreeSet::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains(READER) {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for function in calls_in(&production) {
            if !is_test_code(&relative, &function) {
                found.insert((relative.clone(), function));
            }
        }
    }
    found
}

#[test]
fn every_production_caller_of_the_unopened_node_fingerprint_is_listed() {
    let found = found_callers(&repository_root());
    let allowed: BTreeSet<(String, String)> = ALLOWED
        .iter()
        .map(|(file, function)| (file.to_string(), function.to_string()))
        .collect();
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "callers of the unopened node fingerprint changed.\n  new callers (a caller that \
         grants holds the opened key instead; a report- or refuse-only caller is listed): \
         {unlisted:#?}\n  listed callers no longer present (remove them from ALLOWED): \
         {stale:#?}"
    );
}

#[test]
fn a_planted_granting_caller_is_found_and_is_not_listed() {
    let planted = "fn install_as_node_owned(app_root: &Path) -> Result<()> {\n    let node = ryeos_node_runtime::identity::node_identity_fingerprint_unopened(app_root)?;\n    Ok(())\n}\n";
    let production = rust_source_text::production_text("planted", planted);
    let callers = calls_in(&production);
    assert_eq!(callers, ["install_as_node_owned"]);
    assert!(
        !ALLOWED
            .iter()
            .any(|(_, function)| *function == "install_as_node_owned")
    );
    // The definition itself and a longer name are not calls of the reader.
    let definition =
        "pub fn node_identity_fingerprint_unopened(app_root: &Path) -> Result<String> {\n}\n";
    assert!(calls_in(&rust_source_text::production_text("definition", definition)).is_empty());
    let longer = "fn f() {\n    node_identity_fingerprint_unopened_twice(root);\n}\n";
    assert!(calls_in(&rust_source_text::production_text("longer", longer)).is_empty());
}
