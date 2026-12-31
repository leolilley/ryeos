//! What the clients keep in their durable store (browser local storage on the
//! web): the layout preferences and the pending seat appends, nothing else.
//!
//! A browser seat the configured operator minted for itself is answered in the
//! operator tier, so no read answer may outlive the seat in storage. This guard
//! finds every call that writes the store and holds them to the two writers
//! that keep only the person's own arrangement and their unsent appends. A new
//! writer fails here until it is shown to keep no read answer.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|name| name == "tests" || name == "pkg")
            {
                continue;
            }
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn the_store_is_written_only_by_the_layout_and_the_pending_appends() {
    let clients = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&clients, &mut files);
    let mut writers = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        // Code after a test module is still scanned; the test module itself is
        // not, since a test may write a fixture store.
        let code = text.split("#[cfg(test)]").next().unwrap_or("");
        for line in code.lines() {
            let line = line.trim();
            if line.contains("store.set(") || line.contains("store().set(") {
                let relative = path
                    .strip_prefix(&clients)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                writers.push(relative);
            }
        }
    }
    writers.sort();
    assert_eq!(
        writers,
        ["runtime/src/layout.rs", "runtime/src/retention.rs"],
        "a new writer of the clients' durable store"
    );
}
