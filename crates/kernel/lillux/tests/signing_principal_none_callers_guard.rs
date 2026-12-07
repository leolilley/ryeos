// A retired principal key's standing for a piece of content is judged only
// with the content's digest: `signing_principal_of(key, Some(digest))` answers
// for a retired key only when the node held the content signed by it when the
// retiring record was pinned (or the record vouches for it). With `None` the
// question is only "whose key is this" (display, launch scoping), and the
// answer for a retired key is the principal its record names, whatever was
// signed with it afterwards. A `None` call that feeds a decision to accept
// signed content would therefore let a retired key speak for its principal
// again. So every production call that passes a literal `None` is listed here
// by file and enclosing function, and a new one fails until a reviewer has
// judged that it asks an identity question and grants nothing by the answer.
//
// A call is `signing_principal_of(..)` on the succession graph or on the
// trust store (the same name), in production code (test modules, `tests`
// directories and test support files are not scanned). A second argument that
// is `Some(..)` is the digest form and is not listed. A second argument that
// is neither literal `None` nor `Some(..)` (a variable that may be `None`) is
// listed separately (`PASS_THROUGH`): today only the trust store's own
// wrapper, which hands its caller's option on, so the caller is what the
// `None` list covers.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// (repository-relative file, enclosing function) of every production call
/// that passes a literal `None` as the content digest.
const NONE_CALLERS: &[(&str, &str)] = &[
    // The signer listing shows the project owner a key speaks for.
    (
        "crates/daemon/ryeos-api/src/handlers/trust_list.rs",
        "signer_json",
    ),
    // Launch scoping: which principal an entry's key belongs to.
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "launch_signer_entries",
    ),
    // Whether an authoring key's principal is the project owner being named.
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "registration_owner",
    ),
];

/// (repository-relative file, enclosing function) of every production call
/// whose second argument is neither literal `None` nor `Some(..)`.
const PASS_THROUGH: &[(&str, &str)] = &[(
    "crates/engine/ryeos-engine/src/authority/trust.rs",
    "signing_principal_of",
)];

const NAME: &str = "signing_principal_of";

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Digest {
    Literal,
    Present,
    Other,
}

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

/// Test code the source text cannot mark as test-only.
fn is_test_code(relative: &str, function: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("test_support")
        || relative.contains("/test_support/")
        || function.ends_with("_for_tests")
        || function.starts_with("test_")
}

/// `text` with `//` comments (line, doc) cut to the end of their line. A `//`
/// inside a string literal on the line is kept: more text, never less.
fn without_line_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let mut in_string = false;
        let mut cut = line.len();
        let bytes = line.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'\\' if in_string => index += 1,
                b'"' => in_string = !in_string,
                b'/' if !in_string && bytes.get(index + 1) == Some(&b'/') => {
                    cut = index;
                    break;
                }
                _ => {}
            }
            index += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

/// The name of the last `fn` declared before `offset`.
fn enclosing_function(text: &str, offset: usize) -> String {
    let before = &text[..offset];
    let Some(at) = before.rfind("fn ") else {
        return String::from("<no function>");
    };
    before[at + 3..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The top-level arguments of the call whose `(` is at `open`.
fn arguments(text: &str, open: usize) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut depth = 0_i32;
    let mut start = open + 1;
    let mut args = Vec::new();
    for (index, &byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    let last = text[start..index].trim();
                    if !last.is_empty() {
                        args.push(last.to_string());
                    }
                    return args;
                }
            }
            b',' if depth == 1 => {
                args.push(text[start..index].trim().to_string());
                start = index + 1;
            }
            _ => {}
        }
    }
    panic!("a {NAME} call is never closed");
}

/// The enclosing function and second-argument form of every call in
/// `production`.
fn calls_in(production: &str) -> Vec<(String, Digest)> {
    let text = without_line_comments(production);
    let bytes = text.as_bytes();
    let mut calls = Vec::new();
    for (offset, _) in text.match_indices(NAME) {
        let end = offset + NAME.len();
        if offset > 0 && word_byte(bytes[offset - 1]) {
            continue;
        }
        if end < bytes.len() && word_byte(bytes[end]) {
            continue;
        }
        if !text[end..].trim_start().starts_with('(') {
            continue;
        }
        if text[..offset].trim_end().ends_with("fn") {
            continue;
        }
        let open = end + (text[end..].len() - text[end..].trim_start().len());
        let args = arguments(&text, open);
        let form = match args.get(1).map(String::as_str) {
            Some("None") => Digest::Literal,
            Some(second) if second.starts_with("Some(") || second.starts_with("Some (") => {
                Digest::Present
            }
            _ => Digest::Other,
        };
        calls.push((enclosing_function(&text, offset), form));
    }
    calls
}

fn found_calls(root: &Path, wanted: &Digest) -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = BTreeSet::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains(NAME) {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for (function, form) in calls_in(&production) {
            if &form == wanted && !is_test_code(&relative, &function) {
                found.insert((relative.clone(), function));
            }
        }
    }
    found
}

fn listed(list: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    list.iter()
        .map(|(file, function)| (file.to_string(), function.to_string()))
        .collect()
}

#[test]
fn every_production_none_digest_call_is_listed() {
    let found = found_calls(&repository_root(), &Digest::Literal);
    let allowed = listed(NONE_CALLERS);
    assert_eq!(allowed.len(), NONE_CALLERS.len(), "a site is listed twice");
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "production calls of {NAME}(.., None) changed.\n  new calls (None asks whose key \
         it is, never whether a retired key may stand behind content; pass the content \
         digest when the answer grants anything): {unlisted:#?}\n  listed calls no longer \
         present (remove them from NONE_CALLERS): {stale:#?}"
    );
}

#[test]
fn every_production_non_literal_digest_call_is_listed() {
    let found = found_calls(&repository_root(), &Digest::Other);
    let allowed = listed(PASS_THROUGH);
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "production calls of {NAME} with a digest that is neither None nor Some(..) \
         changed.\n  new calls (the option may be None; judge it like a None call): \
         {unlisted:#?}\n  listed calls no longer present (remove them from PASS_THROUGH): \
         {stale:#?}"
    );
}

#[test]
fn a_planted_none_call_is_found() {
    let planted = "pub fn grant_from_key(graph: &SuccessionGraph, fp: &str) -> bool {\n    graph.signing_principal_of(&fp, None).ok().flatten().is_some()\n}\n\
fn split_over_lines(graph: &SuccessionGraph, fp: &str) {\n    let owner = graph\n        .signing_principal_of(\n            &fp,\n            None,\n        )\n        .ok();\n}\n\
fn spaced(graph: &SuccessionGraph, fp: &str) {\n    graph . signing_principal_of ( fp , None ).ok();\n}\n";
    let production = rust_source_text::production_text("planted", planted);
    let calls = calls_in(&production);
    assert_eq!(
        calls,
        [
            ("grant_from_key".to_string(), Digest::Literal),
            ("split_over_lines".to_string(), Digest::Literal),
            ("spaced".to_string(), Digest::Literal),
        ]
    );
    // None of them is a listed site, so the guard would report each.
    for (function, _) in &calls {
        assert!(!NONE_CALLERS.iter().any(|(_, listed)| listed == function));
    }
}

#[test]
fn digest_calls_tests_comments_and_definitions_are_not_reported() {
    let source = "\
/// Judged with `signing_principal_of(key, None)` only for display.\n\
pub fn signing_principal_of(&self, key: &str, statement_digest: Option<&str>) -> Option<P> {\n    self.graph.signing_principal_of(key, statement_digest).ok().flatten()\n}\n\
fn judged(graph: &SuccessionGraph, fp: &str, digest: &str) {\n    // signing_principal_of(&fp, None) in a comment\n    graph.signing_principal_of(fp, Some(digest)).ok();\n    graph.signing_principal_of(fp, Some(&stored.digest)).ok();\n}\n\
#[cfg(test)]\nmod tests {\n    fn in_test(graph: &SuccessionGraph, fp: &str) {\n        graph.signing_principal_of(fp, None).unwrap();\n    }\n}\n";
    let production = rust_source_text::production_text("planted", source);
    let calls = calls_in(&production);
    assert_eq!(
        calls,
        [
            ("signing_principal_of".to_string(), Digest::Other),
            ("judged".to_string(), Digest::Present),
            ("judged".to_string(), Digest::Present),
        ]
    );
    assert!(!calls.iter().any(|(_, form)| *form == Digest::Literal));
}
