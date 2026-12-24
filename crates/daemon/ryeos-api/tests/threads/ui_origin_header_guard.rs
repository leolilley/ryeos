//! The request's `Origin` header is read in one place. A second reader would
//! be a second opinion about which site a request came from.

use std::path::{Path, PathBuf};

const ALLOWED: &str = "ryeos-api/src/routes/response_modes/cors_policy.rs";

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn reads_origin_header(source: &str) -> bool {
    source.contains("header::ORIGIN")
        || source.contains("from_static(\"origin\")")
        || source
            .lines()
            .any(|line| line.contains("header::{") && line.contains("ORIGIN"))
}

#[test]
fn only_the_cors_policy_reads_the_origin_header() {
    let daemon = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&daemon, &mut files);
    rust_files(&daemon.join("../bin/daemon/src"), &mut files);
    let mut readers: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = path.to_string_lossy();
            !text.contains("/tests/") && !text.contains("/target/")
        })
        .filter(|path| reads_origin_header(&std::fs::read_to_string(path).unwrap()))
        .map(|path| {
            path.canonicalize()
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .filter(|path| !path.ends_with(ALLOWED))
        .collect();
    readers.sort();
    assert!(
        readers.is_empty(),
        "only {ALLOWED} may read the Origin header: {readers:?}"
    );
}
