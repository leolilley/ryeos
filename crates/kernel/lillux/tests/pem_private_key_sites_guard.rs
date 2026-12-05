//! Source guard: no code parses or writes a PEM private key except the pinned
//! Lillux sites.
//!
//! Every private key ryeos writes is a `ryeos/key-file/v1` file and is read
//! through the one Lillux loader. The only places that touch a PEM private
//! key are in `crates/kernel/lillux/src/crypto.rs`: the known-public
//! development-key reader, the one-time `key import` reader, and the test
//! helper that makes a plain PEM to prove both refuse or convert it. A new
//! site anywhere else fails this test until it is reviewed.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The needles that mark a PEM private-key parse or write, built so this file
/// does not contain them literally.
fn needles() -> Vec<String> {
    vec![
        ["from_pkcs8", "_pem"].concat(),
        ["to_pkcs8", "_pem"].concat(),
        ["from_pkcs8", "_der"].concat(),
        ["to_pkcs8", "_der"].concat(),
        ["Decode", "PrivateKey"].concat(),
        ["Encode", "PrivateKey"].concat(),
    ]
}

#[test]
fn only_the_pinned_lillux_sites_touch_a_pem_private_key() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let this_file = root.join("crates/kernel/lillux/tests/pem_private_key_sites_guard.rs");
    let needles = needles();

    let mut found: Vec<(String, usize)> = Vec::new();
    for file in files {
        if file == this_file {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for (index, line) in text.lines().enumerate() {
            if needles.iter().any(|needle| line.contains(needle.as_str())) {
                let relative = file.strip_prefix(&root).unwrap().to_string_lossy();
                found.push((relative.into_owned(), index + 1));
            }
        }
    }
    found.sort();

    // (path, number of lines): the known-public reader, the import reader and
    // the test helper in the same file; nothing else.
    let allowed = [("crates/kernel/lillux/src/crypto.rs", 5usize)];
    let mut counted: Vec<(String, usize)> = Vec::new();
    for (path, _) in &found {
        match counted.last_mut() {
            Some((last, count)) if last == path => *count += 1,
            _ => counted.push((path.clone(), 1)),
        }
    }
    let expected: Vec<(String, usize)> = allowed
        .iter()
        .map(|(path, count)| ((*path).to_owned(), *count))
        .collect();
    assert_eq!(
        counted, expected,
        "a PEM private key may be parsed or written only at the pinned Lillux sites: {found:?}"
    );
}
