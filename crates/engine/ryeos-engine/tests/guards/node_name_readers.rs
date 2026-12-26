//! Nothing but a display reads a node's name.
//!
//! The name in a node's signed public identity is a label for screens. No
//! code trusts, pins, grants or routes by it; those judge by fingerprint and
//! site. This guard reads every Rust file under `crates/` and fails when one
//! reads the name (`read_node_name(` or a `.node_name` access beside
//! `PublicIdentityDoc`) and is not on the list of display readers below. A
//! new display reader is added to the list on purpose, in the same change.
//!
//! Blind spots: a reader that reaches the name through a differently spelled
//! accessor, or through the document's JSON by key, is not seen; the scan
//! covers the two ways the crate's own API hands the name out.

use std::path::{Path, PathBuf};

/// The files that read the name for display, and the code that defines it.
const DISPLAY_READERS: &[&str] = &[
    // The definition and the document it lives in, with their tests.
    "crates/engine/ryeos-node-runtime/src/node_name.rs",
    "crates/engine/ryeos-node-runtime/src/identity.rs",
    "crates/engine/ryeos-node-runtime/src/identity_node_name_tests.rs",
    // `node.status` shows the name.
    "crates/daemon/ryeos-app/src/state.rs",
    // `identity/public_key` shows the name.
    "crates/daemon/ryeos-api/src/handlers/identity_public_key.rs",
    // Tests that read the signed document back to check the name a first run
    // or a rename wrote; they judge nothing by it.
    "crates/daemon/ryeos-node/src/init/genesis_init_tests.rs",
    "crates/daemon/ryeos-node/src/offline_operation/node_rename_tests.rs",
    // This guard.
    "crates/engine/ryeos-engine/tests/guards/node_name_readers.rs",
];

fn reads_the_name(text: &str) -> bool {
    text.contains("read_node_name(")
        || (text.contains("PublicIdentityDoc") && text.contains(".node_name"))
}

/// The paths among `files` (relative path, text) that read the name and are
/// not display readers.
fn violations<'a>(files: &[(&'a str, &str)]) -> Vec<&'a str> {
    files
        .iter()
        .filter(|(path, text)| !DISPLAY_READERS.contains(path) && reads_the_name(text))
        .map(|(path, _)| *path)
        .collect()
}

fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if entry.file_name() != "target" {
                rust_files(&path, found);
            }
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn a_planted_reader_is_found_and_a_display_reader_is_not() {
    let planted = "let name = ryeos_node_runtime::node_name::read_node_name(&path);";
    let field = "use x::PublicIdentityDoc; if doc.node_name == Some(\"a\".into()) {}";
    let unrelated = "let node_name = service_name(&root)?;";
    assert_eq!(
        violations(&[
            ("crates/daemon/ryeos-api/src/auth.rs", planted),
            ("crates/daemon/ryeos-node/src/stop.rs", field),
            ("crates/daemon/ryeos-node/src/supervision.rs", unrelated),
            ("crates/daemon/ryeos-app/src/state.rs", planted),
        ]),
        [
            "crates/daemon/ryeos-api/src/auth.rs",
            "crates/daemon/ryeos-node/src/stop.rs"
        ]
    );
}

#[test]
fn no_code_but_a_display_reads_the_node_name() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repository root above crates/engine/ryeos-engine")
        .to_path_buf();
    let mut paths = Vec::new();
    rust_files(&root.join("crates"), &mut paths);
    assert!(paths.len() > 500, "the scan found the sources");
    let texts: Vec<(String, String)> = paths
        .iter()
        .filter_map(|path| {
            let relative = path
                .strip_prefix(&root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            Some((relative, std::fs::read_to_string(path).ok()?))
        })
        .collect();
    let borrowed: Vec<(&str, &str)> = texts
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    assert!(
        DISPLAY_READERS
            .iter()
            .filter(|path| !path.ends_with("node_name_readers.rs"))
            .all(|path| borrowed
                .iter()
                .any(|(seen, text)| seen == path && reads_the_name(text))),
        "every listed reader still reads the name, so the list has no stale entry"
    );
    assert_eq!(violations(&borrowed), Vec::<&str>::new());
}
