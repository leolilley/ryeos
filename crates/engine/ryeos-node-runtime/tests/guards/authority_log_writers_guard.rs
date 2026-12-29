//! The authority log is written by the act applier alone. Appending and
//! trimming need a log opened to write (`AuthorityLog::open`, which takes the
//! node key and the state lock); a reader opens it with `open_read`. The
//! node's genesis and maintenance's retention trim write through the
//! applier. This guard lists every product file that opens it to write.

use std::path::{Path, PathBuf};

/// The one writer: the act applier.
const WRITERS: &[&str] = &["crates/engine/ryeos-node-runtime/src/act_applier/mod.rs"];

const OPEN_TO_WRITE: &str = "AuthorityLog::open(";

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" && name != "target" {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_the_named_writers_open_the_log_to_write() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .contains(OPEN_TO_WRITE)
        })
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .filter(|path| !path.starts_with("crates/engine/ryeos-node-runtime/src/authority_log/"))
        .collect();
    found.sort();
    assert_eq!(found, WRITERS, "a new writer of the authority log");
}
