//! A node registry built once at boot walks the directory its kind's signed
//! schema names, never a string of its own.
//!
//! Each such builder asks the kind registry for its directory
//! (`KindRegistry::boot_directory`), and that call is also its claim on the
//! kind, so a kind no builder claims is the kind a run resolves from a bundle.
//! A builder that joined a directory name itself would walk a kind it never
//! claimed. This guard reads the non-test Rust of the engine, the application
//! and the node runtime and fails on a join of one of those directory names.
//!
//! Blind spots: a directory built from a variable, or a name spelled in a
//! `format!`, is not seen; the scan covers the literal join the builders used.

use std::path::{Path, PathBuf};

/// The item directories a boot registry builder owns.
const BUILDER_DIRECTORIES: &[&str] = &["handlers", "protocols", "runtimes", "parsers"];

/// The roots the scan reads.
const SCANNED: &[&str] = &[
    "crates/engine/ryeos-engine/src",
    "crates/daemon/ryeos-app/src",
    "crates/engine/ryeos-node-runtime/src",
];

fn is_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs"
}

/// The text above the file's first test module.
fn non_test(text: &str) -> &str {
    text.find("#[cfg(test)]").map_or(text, |at| &text[..at])
}

fn joins_a_builder_directory(text: &str) -> Option<&'static str> {
    BUILDER_DIRECTORIES
        .iter()
        .copied()
        .find(|directory| text.contains(&format!(".join(\"{directory}\")")))
}

/// The paths among `files` (relative path, text) with a literal join, and the
/// directory each joins.
fn violations<'a>(files: &[(&'a str, &str)]) -> Vec<(&'a str, &'static str)> {
    files
        .iter()
        .filter(|(path, _)| !is_test_file(path))
        .filter_map(|(path, text)| joins_a_builder_directory(non_test(text)).map(|d| (*path, d)))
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
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn no_boot_builder_joins_an_item_directory_by_literal() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    for root in SCANNED {
        let mut found = Vec::new();
        rust_files(&repository.join(root), &mut found);
        assert!(!found.is_empty(), "{root} holds no Rust to scan");
        for path in found {
            let relative = path
                .strip_prefix(&repository)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            files.push((relative, std::fs::read_to_string(&path).unwrap()));
        }
    }
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    assert_eq!(violations(&borrowed), Vec::<(&str, &str)>::new());
}

#[test]
fn the_scan_sees_a_planted_literal_join_and_skips_test_code() {
    let planted = "fn load(root: &Path) { let dir = root.join(AI_DIR).join(\"handlers\"); }";
    assert_eq!(
        violations(&[("crates/engine/ryeos-engine/src/x.rs", planted)]),
        [("crates/engine/ryeos-engine/src/x.rs", "handlers")]
    );
    let in_tests =
        "fn ok() {}\n#[cfg(test)]\nmod tests { fn t(p: &Path) { p.join(\"runtimes\"); } }";
    assert!(violations(&[("crates/engine/ryeos-engine/src/y.rs", in_tests)]).is_empty());
    assert!(violations(&[("crates/engine/ryeos-engine/src/z_tests.rs", planted)]).is_empty());
}
