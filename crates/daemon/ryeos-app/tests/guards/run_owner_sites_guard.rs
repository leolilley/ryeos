//! A run's owner is named outright in two places: the route invoker, from the
//! caller its authentication verified, and the launch of a directive a handler
//! route declared, for the identity that installed its bundle. This guard pins every production site
//! that sets a run owner (`with_run_owner(`), that none builds one inline
//! (`run_owner: Some(`), and that the field on `ThreadCreateParams` is never
//! read off the wire. Code under `#[cfg(test)]` does not count.

use std::path::{Path, PathBuf};

use super::rust_source_text;

/// (file, `with_run_owner(` occurrences in production text). The definition
/// is one of them; the executor sites copy the request's owner onto the
/// admission, the invoker sets it from the verified caller, and the detached
/// child's launch sets it to the installer of the bundle whose handler route
/// declared the directive it runs.
const SETTERS: &[(&str, usize)] = &[
    (
        "crates/daemon/ryeos-api/src/routes/invokers/dispatch_invocation.rs",
        1,
    ),
    ("crates/daemon/ryeos-app/src/thread_lifecycle.rs", 1),
    ("crates/engine/ryeos-executor/src/dispatch.rs", 1),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_detached_child.rs",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/dispatch/subprocess_policy.rs",
        1,
    ),
];

const SWEPT: &[&str] = &[
    "crates/daemon",
    "crates/engine/ryeos-executor",
    "crates/bin/daemon",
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
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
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

fn counts(count_in: impl Fn(&str) -> usize) -> std::collections::BTreeMap<String, usize> {
    let root = workspace_root();
    let mut files = Vec::new();
    for crate_dir in SWEPT {
        production_sources(&root.join(crate_dir), &mut files);
    }
    assert!(files.len() > 300, "the sweep found {} files", files.len());
    let mut found = std::collections::BTreeMap::new();
    for file in &files {
        let relative = file
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let production = rust_source_text::production_text(&relative, &text);
        let count = count_in(&production);
        if count > 0 {
            found.insert(relative, count);
        }
    }
    found
}

#[test]
fn only_the_route_invoker_names_a_run_owner() {
    let found = counts(|text| text.matches("with_run_owner(").count());
    let expected: std::collections::BTreeMap<String, usize> = SETTERS
        .iter()
        .map(|(path, count)| ((*path).to_owned(), *count))
        .collect();
    assert_eq!(
        found, expected,
        "a new site that sets a run owner must be listed here with its reason"
    );
}

#[test]
fn no_production_site_builds_a_run_owner_inline() {
    let found = counts(|text| text.matches("run_owner: Some(").count());
    assert!(
        found.is_empty(),
        "a run owner is set only through the route invoker; found {found:?}"
    );
}

#[test]
fn the_thread_create_field_is_never_read_off_the_wire() {
    let text = std::fs::read_to_string(
        workspace_root().join("crates/daemon/ryeos-app/src/thread_lifecycle.rs"),
    )
    .expect("thread lifecycle source");
    let field = text
        .find("    pub run_owner: Option<ryeos_state::principal_id::PrincipalId>,\n}")
        .expect("ThreadCreateParams.run_owner");
    assert!(
        text[..field].trim_end().ends_with("#[serde(skip)]"),
        "ThreadCreateParams.run_owner must be #[serde(skip)]"
    );
}
