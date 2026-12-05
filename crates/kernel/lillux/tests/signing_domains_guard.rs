// Every signing-domain constant in the source is registered in
// `lillux::signature::domains::SIGNING_DOMAINS`, which the item signer uses to
// refuse item content framed as a message of that domain. A signing domain is
// a `const` whose name contains `DOMAIN` and whose string value has the shape
// `ryeos-<words>-v<N>`. A new domain fails here until it is in the list, and a
// listed domain with no constant in the source fails too, so the list is exact.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use lillux::signature::domains::SIGNING_DOMAINS;

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read crate directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == "tests" || name == "benches" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// True for `ryeos-<words>-v<N>`.
fn has_signing_domain_shape(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("ryeos-") else {
        return false;
    };
    let Some((words, version)) = rest.rsplit_once("-v") else {
        return false;
    };
    !words.is_empty()
        && words
            .split('-')
            .all(|word| !word.is_empty() && word.chars().all(|c| c.is_ascii_lowercase()))
        && !version.is_empty()
        && version.chars().all(|c| c.is_ascii_digit())
}

/// Values of every `const <..DOMAIN..>: &str = "<value>";` in `text` whose
/// value has the signing-domain shape.
fn signing_domain_constants(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in text.match_indices("const ") {
        let item = &text[at + "const ".len()..];
        let Some(end) = item.find(';') else { continue };
        let item = &item[..end];
        let Some((name, rest)) = item.split_once(':') else {
            continue;
        };
        if !name.trim().contains("DOMAIN") {
            continue;
        }
        let Some((ty, value)) = rest.split_once('=') else {
            continue;
        };
        if ty.trim() != "&str" {
            continue;
        }
        let value = value.trim();
        let Some(value) = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
        else {
            continue;
        };
        if has_signing_domain_shape(value) {
            found.push(value.to_string());
        }
    }
    found
}

/// Constants in `found` that are not in `listed`, and constants repeated.
fn problems(found: &[String], listed: &[&str]) -> Vec<String> {
    let listed: BTreeSet<&str> = listed.iter().copied().collect();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for value in found {
        if !listed.contains(value.as_str()) {
            out.push(format!("{value} is not in SIGNING_DOMAINS"));
        }
        if !seen.insert(value.as_str()) {
            out.push(format!("{value} is declared by more than one constant"));
        }
    }
    for value in &listed {
        if !seen.contains(value) {
            out.push(format!("{value} is listed but no constant declares it"));
        }
    }
    out
}

#[test]
fn every_signing_domain_constant_is_registered_and_distinct() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains("DOMAIN") {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        found.extend(signing_domain_constants(&production));
    }
    let problems = problems(&found, SIGNING_DOMAINS);
    assert!(
        problems.is_empty(),
        "signing domains and SIGNING_DOMAINS disagree: {problems:?}"
    );
}

#[test]
fn a_planted_unregistered_domain_constant_is_caught() {
    let planted = "pub const PLANTED_SIGNING_DOMAIN: &str = \"ryeos-planted-thing-v1\";\n\
                   const NOT_A_DOMAIN_NAME: &str = \"ryeos.locality.boot.v1\";\n";
    let found = signing_domain_constants(planted);
    assert_eq!(found, vec!["ryeos-planted-thing-v1".to_string()]);
    let problems = problems(&found, &["ryeos-request-v1"]);
    assert!(
        problems
            .iter()
            .any(|p| p == "ryeos-planted-thing-v1 is not in SIGNING_DOMAINS"),
        "{problems:?}"
    );
    let twice = vec![
        "ryeos-request-v1".to_string(),
        "ryeos-request-v1".to_string(),
    ];
    assert!(
        problems_for_twice(&twice)
            .iter()
            .any(|p| p.contains("more than one constant"))
    );
}

fn problems_for_twice(found: &[String]) -> Vec<String> {
    problems(found, &["ryeos-request-v1"])
}
