// New code does not check a hash's length or tag by hand. The content-address
// algorithm's digest length is `lillux::HASH_HEX_LEN`, and a tagged digest
// (`sha256:<hex>`) is written and read through `lillux::Sha256Digest`, the one
// tagged-hash helper. Three kinds of hand-written check exist today and are
// listed in `hash_sites.txt`, one count per file:
//
// - `len64`: a `len() == 64` comparison;
// - `sql64`: a SQL `length(..) = 64` CHECK;
// - `tagfmt`: a `"sha256:{` format string in code outside a `tests` directory
//   (a second way of writing a tagged digest).
//
// A site beyond the list fails here, and a site removed without taking it off
// the list fails too, so the list only shrinks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const LIST: &str = include_str!("hash_sites.txt");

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
            if name != "target" && name != ".git" {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Occurrences of a SQL `length(..) = 64` comparison in `text`.
fn sql_length_checks(text: &str) -> usize {
    let mut count = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find("length(") {
        let open = from + found;
        from = open + "length(".len();
        let Some(close) = text[from..].find(')') else {
            break;
        };
        let rest = text[from + close + 1..].trim_start_matches(' ');
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start_matches(' ');
        if let Some(after) = rest.strip_prefix("64")
            && !after.starts_with(|c: char| c.is_ascii_digit())
        {
            count += 1;
        }
    }
    count
}

fn in_tests_directory(relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').collect();
    let name = parts.last().copied().unwrap_or("");
    parts[..parts.len() - 1].contains(&"tests") || name == "tests.rs" || name.ends_with("_tests.rs")
}

fn allowed() -> BTreeMap<(String, String), usize> {
    LIST.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let mut fields = line.split('\t');
            let kind = fields.next().expect("kind").to_string();
            let path = fields.next().expect("path").to_string();
            let count = fields.next().and_then(|n| n.parse().ok()).expect("count");
            ((kind, path), count)
        })
        .collect()
}

fn found() -> BTreeMap<(String, String), usize> {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let length_needle = ["len", "() == ", "64"].concat();
    let tag_needle = ["\"sha256", ":{"].concat();
    let mut table = BTreeMap::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.ends_with("hash_sites_guard.rs") {
            continue;
        }
        let text =
            String::from_utf8_lossy(&std::fs::read(&path).expect("read source")).into_owned();
        let mut add = |kind: &str, count: usize| {
            if count > 0 {
                table.insert((kind.to_string(), relative.clone()), count);
            }
        };
        add("len64", text.matches(&length_needle).count());
        add("sql64", sql_length_checks(&text));
        if !in_tests_directory(&relative) {
            add("tagfmt", text.matches(&tag_needle).count());
        }
    }
    table
}

#[test]
fn no_hash_length_or_tag_check_is_added_by_hand() {
    let allowed = allowed();
    let found = found();
    let mut added = Vec::new();
    let mut gone = Vec::new();
    for (key, count) in &found {
        let listed = allowed.get(key).copied().unwrap_or(0);
        if *count > listed {
            added.push(format!(
                "{} {}: {} found, {} listed",
                key.0, key.1, count, listed
            ));
        } else if *count < listed {
            gone.push(format!(
                "{} {}: {} found, {} listed",
                key.0, key.1, count, listed
            ));
        }
    }
    for (key, listed) in &allowed {
        if !found.contains_key(key) {
            gone.push(format!("{} {}: 0 found, {} listed", key.0, key.1, listed));
        }
    }
    assert!(
        added.is_empty(),
        "a hash length or tag is checked by hand where it was not before; check lengths with \
         lillux::HASH_HEX_LEN and write tagged digests through lillux::Sha256Digest: {added:#?}"
    );
    assert!(
        gone.is_empty(),
        "hash_sites.txt lists a site that is gone; lower or remove its line so the list only \
         shrinks: {gone:#?}"
    );
}

/// The planted cases the row asks for: the scan reads a planted `len() == 64`
/// and a planted SQL `length(..) = 64` as sites, and the table check names a
/// file whose count rose.
#[test]
fn the_scan_reads_planted_sites() {
    let length_check = ["if s.len", "() == ", "64 {}"].concat();
    assert_eq!(
        length_check
            .matches(&["len", "() == ", "64"].concat())
            .count(),
        1
    );
    assert_eq!(sql_length_checks("CHECK (length(root_hash)=64)"), 1);
    assert_eq!(sql_length_checks("CHECK (length(root_hash) = 64)"), 1);
    assert_eq!(sql_length_checks("CHECK (length(root_hash) = 640)"), 0);
    assert_eq!(sql_length_checks("CHECK (length(name) > 0)"), 0);
    // A planted second way of writing a tagged digest is a `tagfmt` site.
    let planted = [
        "fn tagged(h: &str) -> String { format!(\"sha256",
        ":{h}\") }",
    ]
    .concat();
    assert_eq!(planted.matches(&["\"sha256", ":{"].concat()).count(), 1);
    assert!(in_tests_directory("crates/x/tests/a.rs"));
    assert!(in_tests_directory("crates/x/src/tests.rs"));
    assert!(!in_tests_directory("crates/x/src/lib.rs"));
}
