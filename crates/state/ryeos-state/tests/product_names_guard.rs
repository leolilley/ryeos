//! Shared native code names no hosted-worker product. Two guards:
//!
//! - the production text of every Rust source in a shared crate (comments and
//!   strings included, `#[cfg(test)]` items excluded, read through the shared
//!   `rust_source_text` helper) contains none of the product words, except at
//!   pinned entries. A pin is a path, one word and the exact number of times
//!   it occurs, with the work that removes it; a pin that no longer matches
//!   fails, so a removed name cannot leave a stale allowance behind.
//! - no shared crate depends on a product crate through a normal or build
//!   dependency, except at pinned edges that name the work that removes them.
//!
//! The word list also holds the name of the first acceptance application's
//! harness, `ple`, matched as a whole token so ordinary words do not trip it.
//!
//! "Shared" is structural. A crate is a product crate when its package name
//! holds a product word. Host-adapter crates (`crates/host-adapters/`) run a
//! named workload on purpose and are out of both guards, as are the workspace
//! members under `tests/` in the dependency guard. Test code is out:
//! files under any `tests` directory, `tests.rs`, `*_tests.rs`, and items
//! behind `#[cfg(test)]`. Non-Rust files are out.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const PRODUCT_WORDS: [&str; 5] = ["codex", "claude", "anthropic", "openai", "ple"];

/// Words short enough to sit inside ordinary words ("example", "simple") count
/// only as a whole token: both neighbours must be something other than an
/// ASCII letter or digit. Longer words count anywhere, as before.
const WHOLE_TOKEN_WORDS: [&str; 1] = ["ple"];

/// How many times `word` occurs in `lower_text` under its match rule.
fn occurrences(lower_text: &str, word: &str) -> usize {
    if !WHOLE_TOKEN_WORDS.contains(&word) {
        return lower_text.matches(word).count();
    }
    let bytes = lower_text.as_bytes();
    lower_text
        .match_indices(word)
        .filter(|(start, _)| {
            let before = start.checked_sub(1).map(|i| bytes[i]);
            let after = bytes.get(start + word.len()).copied();
            !before.is_some_and(|b| b.is_ascii_alphanumeric())
                && !after.is_some_and(|b| b.is_ascii_alphanumeric())
        })
        .count()
}

const HOST_ADAPTERS: &str = "crates/host-adapters/";

/// One allowed place a product word still appears.
struct Pin {
    path: &'static str,
    word: &'static str,
    count: usize,
    /// The change that removes this occurrence, in a sentence.
    removed_when: &'static str,
}

/// Removes the Codex words from the CLI.
const CODEX_SIGN_IN_MOVES_TO_BUNDLE: &str =
    "the Codex login composite moves out of the CLI into the codex bundle's signed sign-in graph";
/// Removes the provider words from the directive kind and runtime.
const PROTOCOL_FAMILY_BECOMES_DATA: &str = "a provider's protocol family becomes data its provider record declares, resolved to a registered codec";

const PINS: &[Pin] = &[
    Pin {
        path: "crates/bin/cli/src/codex_device_login.rs",
        word: "codex",
        // A failed login's fix names the command to re-run once, in LOGIN_VERB.
        count: 10,
        removed_when: CODEX_SIGN_IN_MOVES_TO_BUNDLE,
    },
    Pin {
        path: "crates/bin/cli/src/dispatcher.rs",
        word: "codex",
        count: 4,
        removed_when: CODEX_SIGN_IN_MOVES_TO_BUNDLE,
    },
    Pin {
        path: "crates/bin/cli/src/help.rs",
        word: "codex",
        count: 5,
        removed_when: CODEX_SIGN_IN_MOVES_TO_BUNDLE,
    },
    Pin {
        path: "crates/bin/cli/src/lib.rs",
        word: "codex",
        count: 1,
        removed_when: CODEX_SIGN_IN_MOVES_TO_BUNDLE,
    },
    Pin {
        path: "crates/bin/cli/src/lifecycle_commands.rs",
        word: "codex",
        count: 5,
        removed_when: CODEX_SIGN_IN_MOVES_TO_BUNDLE,
    },
    Pin {
        path: "crates/bin/cli/src/tty/help_flow.rs",
        word: "codex",
        count: 2,
        removed_when: CODEX_SIGN_IN_MOVES_TO_BUNDLE,
    },
    Pin {
        path: "crates/kinds/directive-definition/src/lib.rs",
        word: "anthropic",
        count: 5,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
    Pin {
        path: "crates/runtimes/directive/src/provider_adapter/messages.rs",
        word: "anthropic",
        count: 1,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
    Pin {
        path: "crates/runtimes/directive/src/provider_adapter/messages.rs",
        word: "openai",
        count: 7,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
    Pin {
        path: "crates/runtimes/directive/src/provider_adapter/streaming.rs",
        word: "anthropic",
        count: 3,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
    Pin {
        path: "crates/runtimes/directive/src/provider_adapter/streaming.rs",
        word: "claude",
        count: 1,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
    Pin {
        path: "crates/runtimes/directive/src/provider_adapter/streaming.rs",
        word: "openai",
        count: 3,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
    Pin {
        path: "crates/runtimes/directive/src/provider_adapter/tools.rs",
        word: "openai",
        count: 3,
        removed_when: PROTOCOL_FAMILY_BECOMES_DATA,
    },
];

/// One allowed dependency of a shared crate on a product crate.
struct EdgePin {
    package: &'static str,
    dependency: &'static str,
    /// The change that removes this edge, in a sentence.
    removed_when: &'static str,
}

const EDGE_PINS: &[EdgePin] = &[];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/state/ryeos-state")
        .to_path_buf()
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("path under the workspace")
        .to_string_lossy()
        .replace('\\', "/")
}

fn names_a_product(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["codex", "claude"].iter().any(|word| lower.contains(word))
}

/// The package name of a `Cargo.toml`: the first `name = "..."` line after
/// `[package]`.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package && let Some(rest) = line.strip_prefix("name") {
            let value = rest.trim_start().strip_prefix('=')?.trim();
            return Some(value.trim_matches('"').to_owned());
        }
    }
    None
}

/// Every directory under `crates/` that holds a `Cargo.toml`, with its
/// package name.
fn crate_directories(directory: &Path, out: &mut Vec<(PathBuf, String)>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let manifest = directory.join("Cargo.toml");
    if let Ok(text) = std::fs::read_to_string(&manifest)
        && let Some(name) = package_name(&text)
    {
        out.push((directory.to_path_buf(), name));
    }
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && path.file_name().is_none_or(|name| name != "target") {
            crate_directories(&path, out);
        }
    }
}

fn rust_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            if name == "target" || name == "tests" {
                continue;
            }
            rust_sources(&path, out);
        } else if kind.is_file()
            && name.ends_with(".rs")
            && name != "tests.rs"
            && !name.ends_with("_tests.rs")
        {
            out.push(path);
        }
    }
}

/// Every product word in the production text of the shared crates, as
/// (path, word) -> number of occurrences.
fn observed_names(root: &Path) -> BTreeMap<(String, &'static str), usize> {
    let mut crates = Vec::new();
    crate_directories(&root.join("crates"), &mut crates);
    let product_directories: Vec<String> = crates
        .iter()
        .filter(|(_, name)| names_a_product(name))
        .map(|(directory, _)| format!("{}/", relative(root, directory)))
        .collect();
    assert!(
        !product_directories.is_empty(),
        "no product crate found: the structural rule found nothing to exclude"
    );
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    assert!(!files.is_empty(), "no sources under {}", root.display());
    let mut found = BTreeMap::new();
    for file in files {
        let path = relative(root, &file);
        if path.starts_with(HOST_ADAPTERS)
            || product_directories
                .iter()
                .any(|directory| path.starts_with(directory))
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let production = rust_source_text::production_text(&path, &text).to_ascii_lowercase();
        for word in PRODUCT_WORDS {
            let count = occurrences(&production, word);
            if count > 0 {
                found.insert((path.clone(), word), count);
            }
        }
    }
    found
}

/// Every way `observed` and `pins` disagree: a word nobody pinned, a pinned
/// word that occurs a different number of times, a pin that no longer occurs.
fn name_violations(
    observed: &BTreeMap<(String, &'static str), usize>,
    pins: &[Pin],
) -> Vec<String> {
    let mut pinned = BTreeMap::new();
    for pin in pins {
        assert!(
            !pin.removed_when.is_empty(),
            "pin {} names no removing change",
            pin.path
        );
        assert!(
            pinned.insert((pin.path, pin.word), pin).is_none(),
            "pin {} {} is listed twice",
            pin.path,
            pin.word
        );
    }
    let mut violations = Vec::new();
    for ((path, word), count) in observed {
        match pinned.get(&(path.as_str(), *word)) {
            None => violations.push(format!("{path}: names `{word}` {count} time(s), unpinned")),
            Some(pin) if pin.count != *count => violations.push(format!(
                "{path}: `{word}` occurs {count} time(s), the pin ({}) says {}",
                pin.removed_when, pin.count
            )),
            Some(_) => {}
        }
    }
    for ((path, word), pin) in &pinned {
        if !observed.contains_key(&(path.to_string(), *word)) {
            violations.push(format!(
                "{path}: the pin for `{word}` ({}) no longer occurs; delete it",
                pin.removed_when
            ));
        }
    }
    violations
}

#[test]
fn shared_crates_name_no_hosted_worker_product_outside_the_pins() {
    let violations = name_violations(&observed_names(&workspace_root()), PINS);
    assert!(
        violations.is_empty(),
        "shared native code names a hosted-worker product:\n{}",
        violations.join("\n")
    );
}

/// The (package, product dependency) edges of a `cargo metadata --no-deps`
/// document: normal and build dependencies of shared crates only.
fn product_edges(metadata: &serde_json::Value, root: &Path) -> BTreeSet<(String, String)> {
    let packages = metadata["packages"].as_array().expect("packages");
    let product_packages: BTreeSet<&str> = packages
        .iter()
        .filter_map(|package| package["name"].as_str())
        .filter(|name| names_a_product(name))
        .collect();
    assert!(
        !product_packages.is_empty(),
        "no product package found: the structural rule found nothing to guard"
    );
    let mut edges = BTreeSet::new();
    for package in packages {
        let name = package["name"].as_str().expect("package name");
        let manifest = package["manifest_path"].as_str().expect("manifest path");
        // Product crates, host adapters and the workspace members under
        // `tests/` (end-to-end fixtures that nothing depends on) are out.
        if names_a_product(name)
            || manifest.contains(&format!("/{HOST_ADAPTERS}"))
            || Path::new(manifest).starts_with(root.join("tests"))
        {
            continue;
        }
        for dependency in package["dependencies"].as_array().expect("dependencies") {
            // A null kind is a normal dependency; "dev" is test-only.
            if dependency["kind"].as_str() == Some("dev") {
                continue;
            }
            let target = dependency["name"].as_str().expect("dependency name");
            if product_packages.contains(target) {
                edges.insert((name.to_owned(), target.to_owned()));
            }
        }
    }
    edges
}

/// Every way `edges` and `pins` disagree: an unpinned edge, a pin whose edge
/// is gone.
fn edge_violations(edges: &BTreeSet<(String, String)>, pins: &[EdgePin]) -> Vec<String> {
    let mut pinned = BTreeSet::new();
    for pin in pins {
        assert!(
            !pin.removed_when.is_empty(),
            "edge pin {} -> {} names no removing change",
            pin.package,
            pin.dependency
        );
        pinned.insert((pin.package.to_owned(), pin.dependency.to_owned()));
    }
    let mut violations = Vec::new();
    for (package, dependency) in edges.difference(&pinned) {
        violations.push(format!(
            "{package} depends on the product crate {dependency}, unpinned"
        ));
    }
    for (package, dependency) in pinned.difference(edges) {
        violations.push(format!(
            "the pin {package} -> {dependency} no longer occurs; delete it"
        ));
    }
    violations
}

#[test]
fn no_shared_crate_depends_on_a_product_crate_outside_the_pinned_edges() {
    let root = workspace_root();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON");
    let violations = edge_violations(&product_edges(&metadata, &root), EDGE_PINS);
    assert!(
        violations.is_empty(),
        "a shared crate depends on a product crate:\n{}",
        violations.join("\n")
    );
}

#[cfg(test)]
mod planted {
    use super::*;

    fn pin(path: &'static str, word: &'static str, count: usize) -> Pin {
        Pin {
            path,
            word,
            count,
            removed_when: "a test change",
        }
    }

    fn observed(
        entries: &[(&str, &'static str, usize)],
    ) -> BTreeMap<(String, &'static str), usize> {
        entries
            .iter()
            .map(|(path, word, count)| (((*path).to_owned(), *word), *count))
            .collect()
    }

    #[test]
    fn a_product_word_nobody_pinned_is_a_violation() {
        let violations = name_violations(&observed(&[("crates/a/src/lib.rs", "codex", 1)]), &[]);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(
            violations[0].contains("crates/a/src/lib.rs") && violations[0].contains("unpinned")
        );
    }

    #[test]
    fn a_pinned_word_with_another_count_is_a_violation_in_both_directions() {
        let pins = [pin("crates/a/src/lib.rs", "claude", 2)];
        for count in [1, 3] {
            let violations = name_violations(
                &observed(&[("crates/a/src/lib.rs", "claude", count)]),
                &pins,
            );
            assert_eq!(violations.len(), 1, "count {count}: {violations:?}");
            assert!(violations[0].contains("the pin (a test change) says 2"));
        }
        assert!(
            name_violations(&observed(&[("crates/a/src/lib.rs", "claude", 2)]), &pins).is_empty()
        );
    }

    #[test]
    fn a_short_word_counts_as_a_whole_token_only() {
        for text in ["the ple harness", "ple_gateway", "// PLE.", "(ple)", "ple"] {
            assert_eq!(occurrences(&text.to_ascii_lowercase(), "ple"), 1, "{text}");
        }
        for text in [
            "example",
            "simple",
            "plenty",
            "tuple2",
            "ripple_effect",
            "sample",
        ] {
            assert_eq!(occurrences(&text.to_ascii_lowercase(), "ple"), 0, "{text}");
        }
        assert_eq!(occurrences("noclaudehere", "claude"), 1);
    }

    #[test]
    fn the_harness_name_is_a_product_word_and_an_unpinned_one_is_a_violation() {
        assert!(PRODUCT_WORDS.contains(&"ple"));
        let violations = name_violations(&observed(&[("crates/a/src/lib.rs", "ple", 1)]), &[]);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("unpinned"));
    }

    #[test]
    fn a_stale_pin_for_the_harness_name_fails() {
        let pins = [pin("crates/a/src/lib.rs", "ple", 1)];
        let violations = name_violations(&observed(&[]), &pins);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("no longer occurs"));
    }

    #[test]
    fn a_pin_for_a_word_that_no_longer_occurs_is_a_violation() {
        let pins = [pin("crates/a/src/lib.rs", "openai", 1)];
        let violations = name_violations(&observed(&[]), &pins);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("no longer occurs"));
    }

    #[test]
    fn a_word_in_another_file_is_not_covered_by_a_pin_elsewhere() {
        let pins = [pin("crates/a/src/lib.rs", "codex", 1)];
        let violations = name_violations(
            &observed(&[
                ("crates/a/src/lib.rs", "codex", 1),
                ("crates/b/src/lib.rs", "codex", 1),
            ]),
            &pins,
        );
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("crates/b/src/lib.rs"));
    }

    fn metadata(dependency_kind: serde_json::Value, manifest: &str) -> serde_json::Value {
        serde_json::json!({"packages": [
            {"name": "shared", "manifest_path": manifest, "dependencies": [
                {"name": "ryeos-codex-thing", "kind": dependency_kind}
            ]},
            {"name": "ryeos-codex-thing", "manifest_path": "/w/crates/tools/codex-thing/Cargo.toml", "dependencies": []},
        ]})
    }

    #[test]
    fn a_normal_or_build_dependency_on_a_product_crate_is_a_violation() {
        let root = Path::new("/w");
        for kind in [serde_json::Value::Null, serde_json::json!("build")] {
            let edges = product_edges(&metadata(kind, "/w/crates/shared/Cargo.toml"), root);
            let violations = edge_violations(&edges, &[]);
            assert_eq!(violations.len(), 1, "{violations:?}");
            assert!(violations[0].contains("shared") && violations[0].contains("unpinned"));
        }
    }

    #[test]
    fn dev_dependencies_tests_members_and_host_adapters_are_out_and_a_stale_edge_pin_fails() {
        let root = Path::new("/w");
        let dev = product_edges(
            &metadata(serde_json::json!("dev"), "/w/crates/shared/Cargo.toml"),
            root,
        );
        assert!(dev.is_empty());
        let under_tests = product_edges(
            &metadata(serde_json::Value::Null, "/w/tests/e2e/x/Cargo.toml"),
            root,
        );
        assert!(under_tests.is_empty());
        let adapter = product_edges(
            &metadata(
                serde_json::Value::Null,
                "/w/crates/host-adapters/render/Cargo.toml",
            ),
            root,
        );
        assert!(adapter.is_empty());
        let stale = [EdgePin {
            package: "shared",
            dependency: "ryeos-codex-thing",
            removed_when: "a test change",
        }];
        let violations = edge_violations(&BTreeSet::new(), &stale);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].contains("no longer occurs"));
    }
}
