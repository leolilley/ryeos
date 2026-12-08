//! A refusal that has a stable code carries it as a typed value, not as the
//! start of a `CliError::Local` message: such a message would be reported as
//! `cli_internal` while reading like a coded one. This guard fails when a
//! `CliError::Local` is built from a literal that begins `snake_case_code: `,
//! and a planted control proves the scan sees one.

use std::path::{Path, PathBuf};

fn starts_like_a_code(text: &str) -> bool {
    let Some((head, _)) = text.split_once(": ") else {
        return false;
    };
    head.contains('_')
        && head.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && head
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Line numbers of `CliError::Local` constructions whose detail literal starts
/// like a code.
fn offending_lines(source: &str) -> Vec<usize> {
    let mut found = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        if !line.contains("CliError::Local") || !line.contains('{') {
            continue;
        }
        // The detail literal is on this line or within the next two.
        let window = lines[index..lines.len().min(index + 3)].join(" ");
        let Some(open) = window.find("detail") else {
            continue;
        };
        let after = &window[open..];
        let Some(quote) = after.find('"') else {
            continue;
        };
        if starts_like_a_code(&after[quote + 1..]) {
            found.push(index + 1);
        }
    }
    found
}

fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, into);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            into.push(path);
        }
    }
}

#[test]
fn the_scan_sees_a_planted_coded_local_message() {
    let planted = "return Err(CliError::Local {\n    detail: format!(\"planted_refusal_code: {}\", 1),\n});\n";
    assert_eq!(offending_lines(planted), vec![1]);
    let plain = "CliError::Local { detail: format!(\"load verified node policy: {error:#}\") }";
    assert!(offending_lines(plain).is_empty());
}

#[test]
fn no_cli_local_error_is_built_from_a_coded_message() {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut offenders = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        for line in offending_lines(&source) {
            offenders.push(format!("{}:{line}", file.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "build a CodedRefusal instead of a Local message that starts with a code: {offenders:?}"
    );
}
