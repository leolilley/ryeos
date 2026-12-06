//! A browser seat's thread reader reaches a core read only through the
//! compiled dispatch that built it from the sealed attachment. Any other
//! caller of `with_seat_reader` could make a core read judge a call as a seat
//! it is not, so the one production caller is pinned to its file and its
//! enclosing function, and a second caller anywhere in any crate's `src`
//! fails this guard. A function name survives an edit above it, where a line
//! number does not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The one production call, as `(file, enclosing function)`.
const THE_CALLER: (&str, &str) = (
    "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
    "handle",
);

const CALL: &str = concat!(".with_seat_", "reader(");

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
fn production_calls(sources: &[(String, String)]) -> Vec<(String, String)> {
    let mut calls = Vec::new();
    for (relative, text) in sources {
        let production = rust_source_text::production_text(relative, text);
        let mut enclosing = "";
        for line in production.lines() {
            if let Some(name) = declared_function(line) {
                enclosing = name;
            }
            if line.contains(CALL) {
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
fn a_seat_reader_is_attached_only_by_the_compiled_dispatch() {
    let calls = production_calls(&workspace_sources());
    assert_eq!(
        calls,
        vec![(THE_CALLER.0.to_owned(), THE_CALLER.1.to_owned())],
        "with_seat_reader has exactly one production caller, the compiled dispatch"
    );
}

#[test]
fn a_planted_second_caller_is_found() {
    let mut sources: BTreeMap<String, String> = workspace_sources().into_iter().collect();
    sources.insert(
        "crates/daemon/ryeos-api/src/handlers/planted.rs".to_owned(),
        format!("fn planted(ctx: HandlerContext, reader: ThreadReader) {{\n    let _ = ctx{CALL}reader);\n}}\n"),
    );
    let calls = production_calls(&sources.into_iter().collect::<Vec<_>>());
    assert!(
        calls.iter().any(|(file, function)| file
            == "crates/daemon/ryeos-api/src/handlers/planted.rs"
            && function == "planted"),
        "the planted caller is reported: {calls:?}"
    );
    assert_eq!(calls.len(), 2);
}
