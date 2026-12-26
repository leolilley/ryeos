// The node-key-alone completion reseal is the path ruling 1.20 rejected: no
// operator request stands behind it. Its three live callers are a dated gap
// that the live-install work (R-91) removes, routing each change through a
// successor that binds the operator's apply request. This guard pins the
// list so a fourth caller cannot be added, and it fails when a listed caller
// is removed without this list shrinking with it. After R-91 the list is
// empty and so is the function.

use std::path::{Path, PathBuf};

use crate::rust_source_text;

const SEAL: &str = "seal_init_completion_after_bundle_registration_change(";

/// The file that defines it.
const DEFINED_IN: &str = "crates/daemon/ryeos-node/src/init.rs";

/// Callers that exist on 4 Dec 2026, each removed by R-91, with how many
/// calls the file holds.
const GAP_UNTIL_R91: &[(&str, usize)] = &[
    ("crates/daemon/ryeos-api/src/handlers/bundle_install.rs", 1),
    ("crates/daemon/ryeos-api/src/handlers/bundle_remove.rs", 1),
    ("crates/daemon/ryeos-node/src/bundle_install/install.rs", 1),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read directory") {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if !matches!(name, "tests" | "target" | "benches" | "examples") {
                sources(&path, found);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !name.ends_with("tests.rs")
            && !name.ends_with("_tests.rs")
        {
            found.push(path);
        }
    }
}

#[test]
fn only_the_three_dated_callers_reseal_the_completion_under_the_node_key_alone() {
    let root = repo_root();
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    let mut calls: Vec<(String, usize)> = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).expect("read source");
        let production = rust_source_text::production_text(&relative, &source);
        let count = production.matches(SEAL).count();
        if count == 0 {
            continue;
        }
        if relative == DEFINED_IN {
            // The definition itself, once.
            assert_eq!(count, 1, "{relative} calls the node-alone reseal itself");
            continue;
        }
        calls.push((relative, count));
    }
    calls.sort();
    let mut expected: Vec<(String, usize)> = GAP_UNTIL_R91
        .iter()
        .map(|(file, count)| ((*file).to_owned(), *count))
        .collect();
    expected.sort();
    assert_eq!(
        calls, expected,
        "a node-key-alone completion reseal appeared or disappeared; the gap list names R-91 and \
         shrinks only when R-91 removes a caller"
    );
}
