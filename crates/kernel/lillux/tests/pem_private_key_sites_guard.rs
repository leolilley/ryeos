//! Source guard: no code parses or writes a PEM private key except the pinned
//! Lillux sites.
//!
//! Every private key ryeos writes is a `ryeos/key-file/v1` file and is read
//! through the one Lillux loader. The only places that touch a PEM private
//! key are in `crates/kernel/lillux/src/crypto.rs`, each listed here by file
//! and function: the known-public development-key reader, the one-time
//! `key import` reader, the `ryeos init --operator-key` import reader, and the
//! test helper that makes a plain PEM to prove the loader refuses it. A new
//! site anywhere else, or a new function in that file, fails this test until
//! it is reviewed.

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

/// The name of the function a line sits in: the nearest `fn` declaration at or
/// above it, or `(module)` for an unindented line (a `use` at module level).
fn enclosing_fn(lines: &[&str], index: usize) -> String {
    if !lines[index].starts_with(char::is_whitespace) {
        return "(module)".to_owned();
    }
    for line in lines[..=index].iter().rev() {
        let trimmed = line.trim_start();
        let rest = ["pub fn ", "pub(crate) fn ", "pub(super) fn ", "fn "]
            .iter()
            .find_map(|prefix| trimmed.strip_prefix(prefix));
        if let Some(rest) = rest {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            return name;
        }
    }
    "(module)".to_owned()
}

#[test]
fn only_the_pinned_lillux_sites_touch_a_pem_private_key() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let this_file = root.join("crates/kernel/lillux/tests/pem_private_key_sites_guard.rs");
    let needles = needles();

    // (file, function, number of lines) for every needle line.
    let mut found: Vec<(String, String, usize)> = Vec::new();
    for file in files {
        if file == this_file {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if needles.iter().any(|needle| line.contains(needle.as_str())) {
                let relative = file
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let function = enclosing_fn(&lines, index);
                match found
                    .iter_mut()
                    .find(|(path, name, _)| *path == relative && *name == function)
                {
                    Some((_, _, count)) => *count += 1,
                    None => found.push((relative, function, 1)),
                }
            }
        }
    }
    found.sort();

    // The pinned sites, all in one file: the module-level decode import, the
    // known-public development-key reader, the one-time `key import` reader,
    // the `init --operator-key` import reader, and the test helper that makes
    // a plain PEM to prove the loader refuses it. Nothing else.
    let allowed: [(&str, &str, usize); 5] = [
        ("crates/kernel/lillux/src/crypto.rs", "(module)", 1),
        ("crates/kernel/lillux/src/crypto.rs", "import_plain_key", 1),
        (
            "crates/kernel/lillux/src/crypto.rs",
            "load_known_public_signing_key_pem",
            1,
        ),
        ("crates/kernel/lillux/src/crypto.rs", "plain_pem_of", 2),
        (
            "crates/kernel/lillux/src/crypto.rs",
            "read_plain_pem_signing_key_for_import",
            1,
        ),
    ];
    let mut expected: Vec<(String, String, usize)> = allowed
        .iter()
        .map(|(path, name, count)| ((*path).to_owned(), (*name).to_owned(), *count))
        .collect();
    expected.sort();
    assert_eq!(
        found, expected,
        "a PEM private key may be parsed or written only at the pinned Lillux sites"
    );
}
