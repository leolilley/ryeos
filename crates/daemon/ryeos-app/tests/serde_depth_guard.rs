//! No code or manifest may switch off serde_json's recursion limit.
//!
//! serde_json refuses input nested deeper than 128 levels unless the code calls
//! `disable_recursion_limit` or the crate is built with its `unbounded_depth`
//! feature. Parsing untrusted input without that limit can overflow the stack,
//! so this guard fails on:
//!
//! - the text `disable_recursion_limit` in any non-test, non-comment Rust
//!   source under `crates/`;
//! - the text `unbounded_depth` on any non-comment line of any `Cargo.toml`
//!   in the repository, including the tracked-but-gitignored `tests/e2e`
//!   manifests (the sweep walks the directory tree, so it does not depend on
//!   what git lists), whether as a `features = [..]` entry or forwarded
//!   through a `[features]` table;
//! - a `serde_json` dependency (in any dependencies table, including
//!   renamed `package = "serde_json"` entries) that lists `unbounded_depth`
//!   among its features.
//!
//! A `serde_json` dependency written as `workspace = true` or as a plain
//! version string (`serde_json = "1"`) is allowed: neither form can name a
//! feature, so neither can enable `unbounded_depth`.
//!
//! What this guard cannot see: a third-party crate in the dependency graph
//! that enables `serde_json/unbounded_depth` itself. Cargo unifies features
//! across the whole graph, so that would switch the limit off for every
//! serde_json user without any line in this repository saying so. A manifest
//! scan is blind to it; only inspecting the resolved feature set (for example
//! `cargo tree -e features -i serde_json`) shows it.
//!
//! The scan functions are pure over (path, text) pairs, and the planted-control
//! tests prove each rule fires on a violation and stays quiet on clean input.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const FORBIDDEN_CALL: &str = "disable_recursion_limit";
const FORBIDDEN_FEATURE: &str = "unbounded_depth";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

/// Every non-test Rust source under `dir`, relative to `root`.
fn rust_sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            rust_sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

/// Every `Cargo.toml` under `dir`, relative to `root`, wherever it sits.
fn manifests(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "target" | ".git" | "node_modules") {
                continue;
            }
            manifests(root, &path, out);
        } else if name == "Cargo.toml" {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

fn read_all(root: &Path, paths: &[PathBuf]) -> Vec<(String, String)> {
    paths
        .iter()
        .map(|path| {
            (
                path.to_string_lossy().into_owned(),
                std::fs::read_to_string(root.join(path)).unwrap(),
            )
        })
        .collect()
}

fn rust_files() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut paths = Vec::new();
    rust_sources(&root, &root.join("crates"), &mut paths);
    assert!(paths.len() > 500, "the sweep found {} files", paths.len());
    read_all(&root, &paths)
}

fn manifest_files() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut paths = Vec::new();
    manifests(&root, &root, &mut paths);
    assert!(
        paths.len() > 50,
        "the sweep found {} manifests",
        paths.len()
    );
    assert!(
        paths
            .iter()
            .any(|path| path.starts_with("tests/e2e") && path.ends_with("Cargo.toml")),
        "the sweep must reach the tests/e2e manifests"
    );
    read_all(&root, &paths)
}

/// Every file whose production, non-comment Rust text spells the call.
fn rust_violations(files: &[(String, String)]) -> Vec<String> {
    files
        .iter()
        .filter(|(path, text)| {
            rust_source_text::production_text(path, text)
                .lines()
                .any(|line| !line.trim_start().starts_with("//") && line.contains(FORBIDDEN_CALL))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// Whether a `serde_json` dependency value lists the forbidden feature.
fn serde_json_entry_enables(value: &toml::Value) -> bool {
    value
        .get("features")
        .and_then(toml::Value::as_array)
        .is_some_and(|features| {
            features.iter().any(|feature| {
                feature
                    .as_str()
                    .is_some_and(|f| f.ends_with(FORBIDDEN_FEATURE))
            })
        })
}

fn visit_dependencies(value: &toml::Value, in_dependencies: bool, found: &mut bool) {
    let Some(table) = value.as_table() else {
        return;
    };
    for (key, child) in table {
        let renamed = in_dependencies
            && child.get("package").and_then(toml::Value::as_str) == Some("serde_json");
        if in_dependencies && (key == "serde_json" || renamed) && serde_json_entry_enables(child) {
            *found = true;
        }
        visit_dependencies(child, key.ends_with("dependencies"), found);
    }
}

/// Every manifest that enables the feature, by any of the spellings above.
fn manifest_violations(files: &[(String, String)]) -> Vec<String> {
    files
        .iter()
        .filter(|(_, text)| {
            let spelled = text.lines().any(|line| {
                !line.trim_start().starts_with('#') && line.contains(FORBIDDEN_FEATURE)
            });
            // A manifest this parser cannot read (a template with
            // placeholders) is still covered by the text rule above.
            let mut dependency = false;
            if let Ok(parsed) = toml::from_str::<toml::Value>(text) {
                visit_dependencies(&parsed, false, &mut dependency);
            }
            spelled || dependency
        })
        .map(|(path, _)| path.clone())
        .collect()
}

#[test]
fn no_source_disables_the_serde_json_recursion_limit() {
    let found = rust_violations(&rust_files());
    assert!(
        found.is_empty(),
        "serde_json's recursion limit must stay on for untrusted input; bound the input size and \
         depth before parsing instead: {found:#?}"
    );
}

#[test]
fn no_manifest_enables_serde_json_unbounded_depth() {
    let found = manifest_violations(&manifest_files());
    assert!(
        found.is_empty(),
        "no manifest may enable serde_json's unbounded_depth feature: {found:#?}"
    );
}

#[test]
fn plain_version_and_workspace_serde_json_dependencies_are_not_flagged() {
    // Neither form can list a feature, so neither can enable unbounded_depth.
    let clean = vec![(
        "crates/planted/clean/Cargo.toml".to_owned(),
        "[dependencies]\nserde_json = \"1\"\n\n[dev-dependencies]\nserde_json = { workspace = true }\n\n[build-dependencies]\nserde_json = { version = \"1\", features = [\"raw_value\"] }\n"
            .to_owned(),
    )];
    assert!(manifest_violations(&clean).is_empty());
    let clean_rust = vec![(
        "crates/planted/clean/src/lib.rs".to_owned(),
        "// disable_recursion_limit is banned\npub fn parse(text: &str) -> serde_json::Result<serde_json::Value> {\n    serde_json::from_str(text)\n}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = \"disable_recursion_limit\"; }\n}\n"
            .to_owned(),
    )];
    assert!(rust_violations(&clean_rust).is_empty());
}

#[test]
fn a_planted_unbounded_depth_dependency_fails_the_manifest_guard() {
    for (name, text) in [
        (
            "inline",
            "[dependencies]\nserde_json = { version = \"1\", features = [\"unbounded_depth\"] }\n",
        ),
        (
            "workspace table",
            "[workspace.dependencies]\nserde_json = { version = \"1\", features = [\"raw_value\", \"unbounded_depth\"] }\n",
        ),
        (
            "subtable",
            "[dependencies.serde_json]\nversion = \"1\"\nfeatures = [\"unbounded_depth\"]\n",
        ),
        (
            "renamed",
            "[dependencies]\njson = { package = \"serde_json\", version = \"1\", features = [\"unbounded_depth\"] }\n",
        ),
        (
            "forwarded",
            "[dependencies]\nserde_json = \"1\"\n\n[features]\ndeep = [\"serde_json/unbounded_depth\"]\n",
        ),
    ] {
        let planted = vec![("crates/planted/Cargo.toml".to_owned(), text.to_owned())];
        assert_eq!(
            manifest_violations(&planted),
            vec!["crates/planted/Cargo.toml".to_owned()],
            "the {name} spelling must be flagged"
        );
    }
}

#[test]
fn a_planted_disable_recursion_limit_call_fails_the_source_guard() {
    let planted = vec![(
        "crates/planted/src/parse.rs".to_owned(),
        "pub fn parse(text: &str) -> serde_json::Value {\n    let mut de = serde_json::Deserializer::from_str(text);\n    de.disable_recursion_limit();\n    serde::Deserialize::deserialize(&mut de).unwrap()\n}\n"
            .to_owned(),
    )];
    assert_eq!(
        rust_violations(&planted),
        vec!["crates/planted/src/parse.rs".to_owned()]
    );
}
