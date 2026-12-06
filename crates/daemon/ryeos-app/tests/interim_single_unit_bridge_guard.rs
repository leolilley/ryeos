//! The interim single-unit bridge (`AmountSet::single_unit_total`) turns a
//! per-unit total into the unit-less `ThreadUsage` figure. It is called only
//! at the named sites; a new caller would carry a per-unit amount somewhere a
//! unit cannot follow it. The sweep reads non-test, non-comment source the way
//! the other callers guards do.
//!
//! INTERIM: 2c deletes the bridge, every row below goes, and the expected
//! count is zero (OWED x145-2c-delete-bridge).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const BRIDGE: &str = "single_unit_total(";

/// (file, number of occurrences in non-test source): the definition, the
/// forward bridge, the reverse bridge, and the directive runner's usage
/// figure.
const EXPECTED: &[(&str, usize)] = &[
    ("crates/engine/ryeos-accounting/src/unit.rs", 1),
    (
        "crates/daemon/ryeos-app/src/state_store/terminal_envelope.rs",
        1,
    ),
    (
        "crates/daemon/ryeos-app/src/state_store/thread_queries.rs",
        1,
    ),
    ("crates/runtimes/directive/src/runner.rs", 1),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

/// Occurrences of the bridge's own name: not a longer identifier that ends
/// with it (`spend_single_unit_total(`).
fn bridge_calls(line: &str) -> usize {
    line.match_indices(BRIDGE)
        .filter(|(at, _)| {
            !line[..*at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
        .count()
}

fn counts(files: &[(String, String)]) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    for (path, text) in files {
        let production = rust_source_text::production_text(path, text);
        let count: usize = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(bridge_calls)
            .sum();
        if count > 0 {
            found.insert(path.clone(), count);
        }
    }
    found
}

#[test]
fn the_interim_single_unit_bridge_is_called_only_at_the_named_sites() {
    let root = workspace_root();
    let mut paths = Vec::new();
    sources(&root, &root.join("crates"), &mut paths);
    assert!(paths.len() > 500, "the sweep found {} files", paths.len());
    let files: Vec<(String, String)> = paths
        .iter()
        .map(|path| {
            (
                path.to_string_lossy().into_owned(),
                std::fs::read_to_string(root.join(path)).unwrap(),
            )
        })
        .collect();
    let expected: BTreeMap<String, usize> = EXPECTED
        .iter()
        .map(|(file, count)| (file.to_string(), *count))
        .collect();
    let found = counts(&files);
    assert_eq!(
        found, expected,
        "`single_unit_total(` is the interim bridge and is called only at the named sites; \
         carry a per-unit amount through its unit instead of listing a new site"
    );

    // The sweep sees a planted call.
    let planted = vec![(
        "crates/planted/src/lib.rs".to_owned(),
        "fn f(s: &AmountSet) { s.single_unit_total(); spend_single_unit_total(s); }\n".to_owned(),
    )];
    assert_eq!(counts(&planted).get("crates/planted/src/lib.rs"), Some(&1));
}
