//! The service gate's decision is made in one function, `service_gate::decide`.
//! A test-support helper that calls a handler as the gate would have calls
//! that function; one that wrote its own check could pass a call the gate would
//! refuse. So no test-support source holds a capability check of its own: the
//! one that exists today, a proof made for a test that calls a handler
//! directly, is named here with a ceiling that only goes down.
//!
//! The same scan pins who may reach a service handler at all: the executor,
//! through the registry, and the one helper in `state.rs`, which calls
//! `decide` before it enters the handler. A test that looked a handler up
//! itself, in a crate's `tests` or in the workspace's `tests/common`, would
//! skip the gate; this fails it.

use std::path::{Path, PathBuf};

/// `(file, count)`: checks written in test support, each to be removed.
const EXISTING: &[(&str, usize)] = &[("crates/daemon/ryeos-app/src/test_support_grants.rs", 1)];

const CHECK: &str = concat!(".chec", "k(");

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

fn sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "target" || name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The text of `relative` that is test support: the whole of a file named for
/// it, or the `test_support` module of a file that holds one inline.
fn test_support_text<'a>(relative: &str, text: &'a str) -> Option<&'a str> {
    let in_file = relative.contains("/test_support");
    if in_file {
        return Some(text);
    }
    let start = text.find("pub mod test_support {")?;
    Some(&text[start..])
}

/// Each source's count of capability checks inside its test support.
fn checks_in_test_support(sources: &[(String, String)]) -> Vec<(String, usize)> {
    sources
        .iter()
        .filter_map(|(relative, text)| {
            let scope = test_support_text(relative, text)?;
            let judges = scope.contains("Authorizer");
            let count = scope
                .lines()
                .filter(|line| judges && line.contains(CHECK))
                .count();
            (count > 0).then(|| (relative.clone(), count))
        })
        .collect()
}

fn workspace_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    sources(&root.join("tests"), &mut files);
    assert!(files.len() > 100, "the scan reached the workspace's crates");
    files
        .into_iter()
        .map(|path| {
            let relative = path
                .strip_prefix(&root)
                .expect("under the workspace")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            (relative, text)
        })
        .collect()
}

#[test]
fn no_test_support_writes_a_capability_check_of_its_own() {
    let found = checks_in_test_support(&workspace_sources());
    let expected: Vec<(String, usize)> = EXISTING
        .iter()
        .map(|(file, count)| ((*file).to_owned(), *count))
        .collect();
    assert_eq!(
        found, expected,
        "test support calls service_gate::decide; it holds no check of its own"
    );
}

#[test]
fn a_planted_check_in_test_support_is_found() {
    let planted = vec![(
        "crates/daemon/ryeos-api/src/test_support.rs".to_owned(),
        format!("fn gate(a: Authorizer) {{\n    let _ = a{CHECK}&grant, &policy, &target);\n}}\n"),
    )];
    assert_eq!(
        checks_in_test_support(&planted),
        vec![("crates/daemon/ryeos-api/src/test_support.rs".to_owned(), 1)]
    );
}

const HANDLER_CALL: &str = concat!(".handler", ")(");
const REGISTRY_LOOKUP: &str = concat!(".services", ".get(&");

/// The sources' lookups of a handler through the registry, counted per file:
/// `.services` followed, across any whitespace, by `.get(&`.
fn registry_lookups(sources: &[(String, String)]) -> Vec<(String, usize)> {
    sources
        .iter()
        .filter_map(|(relative, text)| {
            let squeezed: String = text.split_whitespace().collect();
            let count = squeezed.matches(REGISTRY_LOOKUP).count();
            (count > 0).then(|| (relative.clone(), count))
        })
        .collect()
}

#[test]
fn only_the_executor_and_the_state_helper_reach_a_service_handler() {
    let sources = workspace_sources();
    let lookups: Vec<(String, usize)> = registry_lookups(&sources)
        .into_iter()
        .filter(|(file, _)| file.starts_with("crates/") || file.starts_with("tests/"))
        .collect();
    assert_eq!(
        lookups,
        vec![("crates/engine/ryeos-executor/src/executor.rs".to_owned(), 2)],
        "the executor is the one caller that looks a handler up in the registry"
    );
    let direct: Vec<&str> = sources
        .iter()
        .filter(|(_, text)| text.contains(HANDLER_CALL))
        .map(|(file, _)| file.as_str())
        .collect();
    assert_eq!(
        direct,
        vec!["crates/daemon/ryeos-app/src/state.rs"],
        "the state helper is the one place a descriptor's handler is called"
    );
    let state = sources
        .iter()
        .find(|(file, _)| file == "crates/daemon/ryeos-app/src/state.rs")
        .map(|(_, text)| text.as_str())
        .expect("state.rs");
    let call = state.find(HANDLER_CALL).expect("the helper's call");
    let before = &state[..call];
    let function = &before[before.rfind("pub fn call_service").expect("call_service")..];
    assert!(
        function.contains("service_gate::decide("),
        "call_service judges the call with service_gate::decide before it enters the handler"
    );
}
