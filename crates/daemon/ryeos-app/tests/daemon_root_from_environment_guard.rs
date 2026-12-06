//! The daemon serves one node: the app root it was started on, carried in its
//! config as `config.app_root`. Daemon-side code never looks its root up
//! again from the process environment or the user's data directory. A daemon
//! started by the host service runs with no `RYEOS_APP_ROOT` and with the
//! account's own home, so such a lookup resolves the user's default app root
//! and a daemon on another root would write that root's files.
//!
//! The root is resolved once, where the process starts: node-runtime's
//! `Config` (from `--app-root`, then the variable, then the default), and the
//! resolver functions' own definitions in `roots.rs`. This guard fails on any
//! other path-qualified call of those resolvers, or any read of the variable,
//! in the production text of the daemon-side crates.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The crates whose code runs inside the daemon process.
const SWEPT: &[&str] = &[
    "crates/bin/daemon/src",
    "crates/daemon",
    "crates/engine",
    "crates/kernel",
    "crates/state",
];

/// What resolves a root from the environment or the user's data directory.
/// The resolver names are split so this file is not itself a caller to other
/// guards that search the workspace.
const LOOKUPS: &[&str] = &[
    concat!("roots::", "app_root("),
    concat!("roots::", "install_root("),
    concat!("roots::", "runtime_root("),
    concat!("roots::", "bundle_roots("),
    concat!("roots::", "platform_default_app_root("),
    concat!("var(\"RYEOS_", "APP_ROOT\")"),
    concat!("var_os(\"RYEOS_", "APP_ROOT\")"),
    concat!(".data_", "dir()"),
];

/// The process-start sites: the resolvers themselves, and the daemon's config
/// resolution from its command line.
const START_SITES: &[&str] = &[
    "crates/engine/ryeos-engine/src/roots.rs",
    "crates/engine/ryeos-node-runtime/src/config.rs",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/daemon/ryeos-app")
        .to_path_buf()
}

fn production_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            production_sources(&path, out);
        } else if kind.is_file()
            && path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path);
        }
    }
}

/// Each (file, lookup) the production `text` of `relative` makes.
fn lookups_in(relative: &str, text: &str) -> Vec<String> {
    let production = rust_source_text::production_text(relative, text);
    LOOKUPS
        .iter()
        .filter(|lookup| production.contains(**lookup))
        .map(|lookup| format!("{relative}: {lookup}"))
        .collect()
}

#[test]
fn daemon_side_code_never_resolves_its_root_from_the_environment() {
    let root = workspace_root();
    let mut files = Vec::new();
    for crate_dir in SWEPT {
        production_sources(&root.join(crate_dir), &mut files);
    }
    assert!(files.len() > 300, "the sweep found {} files", files.len());
    let mut found = Vec::new();
    let mut start_sites_seen = Vec::new();
    for file in &files {
        let relative = file
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let hits = lookups_in(&relative, &text);
        if START_SITES.contains(&relative.as_str()) {
            if !hits.is_empty() {
                start_sites_seen.push(relative);
            }
            continue;
        }
        found.extend(hits);
    }
    assert!(
        found.is_empty(),
        "daemon-side code resolves a root from the environment or the user's data directory; \
         use the daemon's `config.app_root` (a host-service daemon has no RYEOS_APP_ROOT, so \
         the lookup lands on the user's default app root):\n{}",
        found.join("\n")
    );
    start_sites_seen.sort();
    assert_eq!(
        start_sites_seen, START_SITES,
        "a listed start site no longer resolves the root; remove it from START_SITES"
    );
}

#[test]
fn the_guard_turns_red_on_a_planted_lookup() {
    let planted = concat!(
        "pub fn projects(state: &AppState) -> PathBuf {\n",
        "    ryeos_engine::roots::",
        "app_root().unwrap().join(\".ryeos\")\n}\n",
        "fn other() { std::env::var_os(\"RYEOS_",
        "APP_ROOT\"); }\n"
    );
    assert_eq!(lookups_in("planted.rs", planted).len(), 2);
    // Under test, and through the node's own config, nothing is found.
    let fine = concat!(
        "fn projects(state: &AppState) -> PathBuf { state.config.app_root.clone() }\n",
        "#[cfg(test)]\nmod tests {\n    fn t() { ryeos_engine::roots::",
        "app_root(); }\n}\n"
    );
    assert!(lookups_in("fine.rs", fine).is_empty());
}
