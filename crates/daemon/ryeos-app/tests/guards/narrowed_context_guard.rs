//! A run's nested work never holds the authority of the request that started
//! it. The context a thread's callbacks retain from ingress reaches nested
//! work (a service callback, a detached child, a followed child) only through
//! `ThreadAuthState::narrowed_handler_context`, which narrows it. So the
//! retained context stays private to its store, the narrowing accessor has
//! exactly the three nested-work callers, and the one raw reads of the
//! retained context are pinned to the functions that only read it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::rust_source_text;

/// The production callers of `narrowed_handler_context`, as `(file, function)`.
const NARROWING_CALLERS: [(&str, &str); 3] = [
    (
        "crates/engine/ryeos-executor/src/execution/runtime_dispatch.rs",
        "callback_execution_context",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_detached_child.rs",
        "spawn_detached_child",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_follow_child.rs",
        "handle",
    ),
];

/// The production reads of a thread's retained context that do not narrow it:
/// one hashes its identity fields, one compares it against the grant it was
/// admitted for. Neither hands it on.
const RAW_READERS: [(&str, &str); 2] = [
    (
        "crates/engine/ryeos-executor/src/execution/runtime_dispatch.rs",
        "runtime_action_request_hash",
    ),
    (
        "crates/bin/daemon/src/uds/server/workload_client.rs",
        "validate_live_boot",
    ),
];

/// The production sites that give a context the fresh-act fact, as
/// `(file, function)`: where a request enters (a signed invoker, the stopped
/// node's host) and the UI dispatch, which keeps or drops it and never creates
/// it, and the test fixture that leaves a context as the service gate does.
/// Nested work never appears here.
const FRESH_ACT_SETTERS: [(&str, &str); 4] = [
    (
        "crates/bin/daemon/src/main.rs",
        "standalone_operator_handler_context",
    ),
    (
        "crates/daemon/ryeos-api/src/routes/invocation.rs",
        "handler_context",
    ),
    (
        "crates/daemon/ryeos-api/src/test_support/gated.rs",
        "fresh_request",
    ),
    (
        "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
        "select_trusted_handler_context",
    ),
];

const FRESH_ACT_SET: &str = concat!(".with_fresh_", "act(");
const NARROWING_CALL: &str = concat!(".narrowed_handler_", "context(");
const RAW_READ: &str = concat!(".handler_", "context()");

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

fn crate_sources(directory: &Path, inside_src: bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == "target" || name.to_string_lossy().starts_with('.') {
            continue;
        }
        if path.is_dir() {
            crate_sources(&path, inside_src || name == "src", out);
        } else if inside_src && path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn workspace_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    crate_sources(&root.join("crates"), false, &mut files);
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

fn declared_function(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    loop {
        let stripped = [
            "pub(crate) ",
            "pub(super) ",
            "pub ",
            "async ",
            "unsafe ",
            "const ",
        ]
        .iter()
        .find_map(|qualifier| rest.strip_prefix(qualifier));
        match stripped {
            Some(after) => rest = after,
            None => break,
        }
    }
    let name = rest.strip_prefix("fn ")?;
    let end = name
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(name.len());
    (end > 0).then(|| &name[..end])
}

/// A method chain on one line: a line that begins with `.` joins the line
/// before it, so a call split across lines is one line to the scan.
fn joined_chains(production: &str) -> Vec<(String, String)> {
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut enclosing = String::new();
    for line in production.lines() {
        if let Some(name) = declared_function(line) {
            enclosing = name.to_owned();
        }
        let trimmed = line.trim();
        match lines.last_mut() {
            Some((previous, _)) if trimmed.starts_with('.') => previous.push_str(trimmed),
            _ => lines.push((trimmed.to_owned(), enclosing.clone())),
        }
    }
    lines
}

/// Production lines of `sources` holding `needle` (and, when `receiver` is
/// set, that text before it), as `(file, enclosing function)`.
fn production_sites(
    sources: &[(String, String)],
    needle: &str,
    receiver: Option<&str>,
) -> Vec<(String, String)> {
    let mut sites = Vec::new();
    for (relative, text) in sources {
        let production = rust_source_text::production_text(relative, text);
        for (line, function) in joined_chains(&production) {
            let Some(at) = line.find(needle) else {
                continue;
            };
            if receiver.is_none_or(|receiver| line[..at].contains(receiver)) {
                sites.push((relative.clone(), function));
            }
        }
    }
    sites.sort();
    sites.dedup();
    sites
}

fn pinned(sites: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut sites: Vec<_> = sites
        .iter()
        .map(|(file, function)| ((*file).to_owned(), (*function).to_owned()))
        .collect();
    sites.sort();
    sites
}

#[test]
fn nested_work_takes_its_context_only_from_the_narrowing_accessor() {
    let sites = production_sites(&workspace_sources(), NARROWING_CALL, None);
    // The accessor's own definition is in the store; its declaration is not a call.
    let callers: Vec<_> = sites
        .into_iter()
        .filter(|(file, _)| file != "crates/daemon/ryeos-app/src/callback_token.rs")
        .collect();
    assert_eq!(
        callers,
        pinned(&NARROWING_CALLERS),
        "a run's nested work (service callback, detached child, followed child) takes its \
         context from the narrowing accessor, and from nowhere else"
    );
}

#[test]
fn the_fresh_act_fact_is_given_only_where_a_request_enters() {
    let sites: Vec<_> = production_sites(&workspace_sources(), FRESH_ACT_SET, None)
        .into_iter()
        .filter(|(file, _)| file != "crates/daemon/ryeos-app/src/handler_context.rs")
        .collect();
    assert_eq!(
        sites,
        pinned(&FRESH_ACT_SETTERS),
        "only a request's entry gives a context the fact; nested work receives it through the \
         narrowing accessor, which clears it"
    );
}

#[test]
fn a_threads_retained_context_is_read_but_never_handed_on() {
    let sites = production_sites(&workspace_sources(), RAW_READ, Some("thread_auth"));
    assert_eq!(
        sites,
        pinned(&RAW_READERS),
        "the retained ingress context is read in these functions only; any other use of it \
         must go through the narrowing accessor"
    );
}

#[test]
fn the_retained_context_is_not_a_public_field() {
    let source = std::fs::read_to_string(
        workspace_root().join("crates/daemon/ryeos-app/src/callback_token.rs"),
    )
    .expect("read the store");
    let production = rust_source_text::production_text("callback_token.rs", &source);
    assert!(
        !production.contains("pub handler_context:")
            && !production.contains("pub(crate) handler_context:"),
        "the retained context is a private field of the thread's authority"
    );
}

#[test]
fn a_planted_unnarrowed_hand_on_is_found() {
    let mut sources: BTreeMap<String, String> = workspace_sources().into_iter().collect();
    sources.insert(
        "crates/engine/ryeos-executor/src/execution/planted_child.rs".to_owned(),
        format!(
            "fn spawn_planted(thread_auth: &ThreadAuthState) {{\n    let child = thread_auth\n        {RAW_READ}\n        .cloned();\n}}\n"
        ),
    );
    let sources: Vec<_> = sources.into_iter().collect();
    let sites = production_sites(&sources, RAW_READ, Some("thread_auth"));
    assert!(
        sites.iter().any(|(file, function)| file
            == "crates/engine/ryeos-executor/src/execution/planted_child.rs"
            && function == "spawn_planted"),
        "the planted hand-on is reported: {sites:?}"
    );
}
