//! A queued act reaches the runtime only through the one hook that judges it
//! again at delivery. The staged inputs are drained by exactly one function,
//! the poll, and that function hands one on only after `deliver_queued_act`
//! answers `Delivered`, which it does only once the outcome is on the chain.
//! Any other drain of the live-input queue, or any other caller of the hook,
//! is a second path to the runtime that skips the judging, so both are pinned
//! to their file and enclosing function. A planted second caller of each is
//! found.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::rust_source_text;

/// The one production drain of the staged inputs, as `(file, function)`.
const THE_DRAIN: (&str, &str) = (
    "crates/bin/daemon/src/uds/server.rs",
    "handle_poll_input_judged",
);

/// The one production caller of the hook, as `(file, function)`.
const THE_DELIVERY: (&str, &str) = ("crates/bin/daemon/src/uds/server.rs", "handle_poll_input");

const DRAIN: &str = concat!("live_input", ".drain(");
const DELIVER: &str = concat!("deliver_queued", "_act(");

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

/// Every `.rs` file under a `src` directory of any crate.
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

/// The name a line declares when it opens a function, whatever its
/// qualifiers.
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

/// The production calls in `sources` (relative path, text), as
/// `(file, enclosing function)`. A call outside any function is reported with
/// an empty name.
fn production_calls(sources: &[(String, String)], call: &str) -> Vec<(String, String)> {
    let mut calls = Vec::new();
    for (relative, text) in sources {
        let production = rust_source_text::production_text(relative, text);
        let mut enclosing = "";
        for line in production.lines() {
            if let Some(name) = declared_function(line) {
                enclosing = name;
            }
            if line.contains(call) && declared_function(line).is_none() {
                calls.push((relative.clone(), enclosing.to_owned()));
            }
        }
    }
    calls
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

#[test]
fn the_staged_inputs_are_drained_only_by_the_poll() {
    let calls = production_calls(&workspace_sources(), DRAIN);
    assert_eq!(
        calls,
        vec![(THE_DRAIN.0.to_owned(), THE_DRAIN.1.to_owned())],
        "the live-input queue has exactly one production drain"
    );
}

#[test]
fn a_queued_act_is_judged_only_where_the_poll_hands_it_on() {
    let calls = production_calls(&workspace_sources(), DELIVER);
    assert_eq!(
        calls,
        vec![(THE_DELIVERY.0.to_owned(), THE_DELIVERY.1.to_owned())],
        "the hook has exactly one production caller, the poll"
    );
}

#[test]
fn a_planted_second_drain_and_a_planted_second_caller_are_found() {
    let mut sources: BTreeMap<String, String> = workspace_sources().into_iter().collect();
    sources.insert(
        "crates/daemon/ryeos-api/src/handlers/planted.rs".to_owned(),
        format!(
            "fn planted(state: &AppState) {{\n    let _ = state.{DRAIN}\"t\");\n    let _ = queued_acts::{DELIVER}state, \"c\", \"t\", 1);\n}}\n"
        ),
    );
    let sources = sources.into_iter().collect::<Vec<_>>();
    for call in [DRAIN, DELIVER] {
        let calls = production_calls(&sources, call);
        assert!(
            calls.iter().any(|(file, function)| file
                == "crates/daemon/ryeos-api/src/handlers/planted.rs"
                && function == "planted"),
            "the planted call of {call} is reported: {calls:?}"
        );
        assert_eq!(calls.len(), 2);
    }
}
