// The signed time on a signature line is the signer's own claim: the signature
// covers it, so it cannot be changed after signing, but nothing makes it true.
// A reader that takes the time off a parsed signature header for any purpose
// beyond handing it to the verifier is listed in `signed_at_readers.txt` with
// what it does with it, one count per file. A reader beyond the list fails
// here, and a reader removed without taking it off the list fails too.
//
// Readers are found by scanning non-test source for `<header>.timestamp` where
// the header is a parsed signature header and the use is not a leading `&`
// argument handed to a verifier.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const LIST: &str = include_str!("signed_at_readers.txt");
const HEADER_NAMES: [&str; 4] = ["header", "sig_header", "signature", "sidecar_header"];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read directory") {
        let path = entry.expect("directory entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if path.is_dir() {
            if name != "target" && name != ".git" && name != "tests" {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            out.push(path);
        }
    }
}

fn reads(text: &str) -> usize {
    let production = text.split("#[cfg(test)]").next().unwrap_or(text);
    production
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//")
                && !trimmed.starts_with('&')
                && HEADER_NAMES
                    .iter()
                    .any(|name| line.contains(&format!("{name}.timestamp")))
        })
        .count()
}

#[test]
fn every_reader_of_a_signed_time_is_listed_with_what_it_does() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = BTreeMap::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read source");
        let count = reads(&text);
        if count > 0 {
            let relative = file
                .strip_prefix(&root)
                .expect("under root")
                .to_string_lossy()
                .replace('\\', "/");
            found.insert(relative, count);
        }
    }
    let mut listed = BTreeMap::new();
    for line in LIST
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut parts = line.splitn(3, '\t');
        let path = parts.next().expect("path").to_owned();
        let count: usize = parts.next().expect("count").parse().expect("count number");
        assert!(
            parts.next().is_some_and(|what| !what.trim().is_empty()),
            "{path}: say what the reader does with the signer's claimed time"
        );
        listed.insert(path, count);
    }
    assert_eq!(
        found, listed,
        "a reader of a signed time is not listed (or a listed one is gone): update signed_at_readers.txt"
    );
}
