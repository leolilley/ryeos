//! The node's principal pins are read through one accessor, one snapshot per
//! decision, and nothing keeps a copy past the decision.
//!
//! The pins sit in a swappable holder so a pin written on a live node takes
//! effect for the next decision. That holds only if every production reader
//! takes the whole set once, through `current_pins(`, inside the decision, and
//! never stores it. This guard fails when:
//!
//! - a file other than the ownership resolver and the trust store calls
//!   `current_pins(`;
//! - a function in those two files calls it more than once (two snapshots in
//!   one decision could straddle a swap);
//! - a file other than the pin writers (`principal_pin.rs`) and the holder's
//!   own definition (`ownership.rs`) that works with the holder replaces its
//!   contents (`swap(` or `fill_if_unset(`), so only a pin writer under the pin
//!   lock does;
//! - a struct field outside the pin store's own files holds the pins
//!   (`PrincipalPinEntry` in a field type) or the holder is kept past a
//!   request.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const READERS: &[&str] = &[
    "crates/engine/ryeos-engine/src/authority/trust/ownership.rs",
    "crates/engine/ryeos-engine/src/authority/trust.rs",
];

/// Files that own the pins' types and storage.
const STORES: &[&str] = &[
    "crates/engine/ryeos-engine/src/authority/trust/ownership.rs",
    "crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs",
];

/// Files that may name the holder type: the stores, the trust store that
/// hands it out, and the one production writer that swaps it.
const HOLDER_USERS: &[&str] = &[
    "crates/engine/ryeos-engine/src/authority/trust/ownership.rs",
    "crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs",
    "crates/engine/ryeos-engine/src/authority/trust.rs",
    "crates/daemon/ryeos-api/src/handlers/principal_record_extend.rs",
];

/// The only files that replace the holder's contents: the holder's own
/// definition and the pin writers, which hold the pin lock.
const WRITERS: &[&str] = &[
    "crates/engine/ryeos-engine/src/authority/trust/ownership.rs",
    "crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs",
];

const FILL: &str = concat!("fill_if_", "unset(");

const ACCESSOR: &str = concat!("current_", "pins(");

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

/// Every way `sources` breaks the rules, as readable lines.
fn violations(sources: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (relative, text) in sources {
        let production = rust_source_text::production_text(relative, text);
        let is_reader = READERS.contains(&relative.as_str());
        if !is_reader && production.contains(ACCESSOR) {
            found.push(format!("{relative}: reads the pins outside the resolver"));
        }
        if is_reader {
            // Split into functions at each `fn `; a function's text runs to
            // the next one, so a second snapshot in it is counted.
            for chunk in production.split("fn ").skip(1) {
                let name: String = chunk
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                // The accessor's own definition is not a call.
                if name == "current_pins" {
                    continue;
                }
                let calls = chunk.matches(ACCESSOR).count();
                if calls > 1 {
                    found.push(format!(
                        "{relative}: `{name}` takes {calls} snapshots of the pins"
                    ));
                }
            }
        }
        if !STORES.contains(&relative.as_str()) {
            for (index, line) in production.lines().enumerate() {
                let field = line.trim_start().starts_with("pub ")
                    || line
                        .trim_start()
                        .chars()
                        .next()
                        .is_some_and(char::is_alphabetic);
                if field
                    && line.contains(": ")
                    && !line.contains("fn ")
                    && !line.contains("let ")
                    && line.contains("PrincipalPinEntry")
                    && !line.contains("&[")
                    && !line.contains("&Vec")
                    && line.trim_end().ends_with(',')
                {
                    found.push(format!(
                        "{relative}:{}: a field holds principal pins",
                        index + 1
                    ));
                }
            }
        }
        let works_with_holder = production.contains("PrincipalPinView")
            || production.contains("principal_pin_view(")
            || production.contains("shared_for(");
        if works_with_holder
            && !WRITERS.contains(&relative.as_str())
            && (production.contains(".swap(") || production.contains(FILL))
        {
            found.push(format!("{relative}: replaces the pin holder's contents"));
        }
        if !HOLDER_USERS.contains(&relative.as_str()) && production.contains("PrincipalPinView") {
            found.push(format!("{relative}: names the pin holder"));
        }
    }
    found
}

#[test]
fn production_readers_take_one_snapshot_through_the_one_accessor() {
    let found = violations(&workspace_sources());
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_planted_cached_copy_or_second_snapshot_is_found() {
    let mut sources = workspace_sources();
    sources.push((
        "crates/daemon/ryeos-api/src/handlers/planted.rs".to_owned(),
        format!(
            "struct Cache {{\n    pins: Vec<PrincipalPinEntry>,\n}}\nfn planted(g: &G) {{\n    let _ = g.{ACCESSOR});\n}}\nuse PrincipalPinView;\n"
        ),
    ));
    sources.push((
        "crates/engine/ryeos-engine/src/authority/trust/ownership.rs".to_owned(),
        format!("fn two(g: &G) {{\n    let a = g.{ACCESSOR});\n    let b = g.{ACCESSOR});\n}}\n"),
    ));
    sources.push((
        "crates/daemon/ryeos-api/src/handlers/planted_writer.rs".to_owned(),
        "fn planted(root: &Path, pins: Vec<PrincipalPinEntry>) {\n    PrincipalPinView::shared_for(root).swap(pins);\n}\n"
            .to_owned(),
    ));
    let found = violations(&sources).join("\n");
    assert!(
        found.contains("planted.rs: reads the pins outside"),
        "{found}"
    );
    assert!(
        found.contains("planted.rs:2: a field holds principal pins"),
        "{found}"
    );
    assert!(
        found.contains("planted.rs: names the pin holder"),
        "{found}"
    );
    assert!(found.contains("`two` takes 2 snapshots"), "{found}");
    assert!(
        found.contains("planted_writer.rs: replaces the pin holder's contents"),
        "{found}"
    );
}
