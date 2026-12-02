//! A browser seat's thread reader reaches a core read only through the
//! compiled dispatch that built it from the sealed attachment. Any other
//! caller of `with_seat_reader` could make a core read judge a call as a seat
//! it is not, so the one production caller is pinned to its file and line,
//! and a second caller anywhere in any crate's `src` fails this guard.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The one production call, as `(file, line)`.
const THE_CALLER: (&str, usize) = (
    "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs",
    338,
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

/// The production calls in `sources` (relative path, text), as
/// `(file, line)`.
fn production_calls(sources: &[(String, String)]) -> Vec<(String, usize)> {
    let mut calls = Vec::new();
    for (relative, text) in sources {
        let production = rust_source_text::production_text(relative, text);
        for (index, line) in production.lines().enumerate() {
            if line.contains(CALL) {
                calls.push((relative.clone(), index + 1));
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
        vec![(THE_CALLER.0.to_owned(), THE_CALLER.1)],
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
        calls.iter().any(
            |(file, line)| file == "crates/daemon/ryeos-api/src/handlers/planted.rs" && *line == 2
        ),
        "the planted caller is reported: {calls:?}"
    );
    assert_eq!(calls.len(), 2);
}
