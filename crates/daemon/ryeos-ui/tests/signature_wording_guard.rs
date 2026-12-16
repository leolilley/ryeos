// A signature or endorsement shows only that a key signed these bytes at a
// recorded time. No shipped wording, view or Surface text may say more
// (rulings 1.73). The list is phrases, so true sentences are not blocked:
// "signature verifies" and "verification failed: signer_revoked" are fine.
//
// "reviewed by" and "approved by" are allowed only in a view field the view
// contract binds to a named signed review or approval record. No shipped
// view binds one yet, so they are forbidden everywhere until one does.

use std::path::{Path, PathBuf};

const FORBIDDEN_PHRASES: &[&str] = &[
    "verified person",
    "verified author",
    "verified identity",
    "verified user",
    "certified",
    "guaranteed",
    "trusted author",
    "trustworthy",
    "safe to run",
    "safe to install",
    "is safe",
    "real name",
    "legal name",
    "reviewed by",
    "approved by",
    "endorsed as",
];

/// Rust sources whose string literals a person can read: every client and the
/// UI daemon's own code. Typed engine, state, api and CLI texts name a check,
/// not a person, and are not drawn as sentences, so none is listed here.
const SCANNED_RUST_DIRS: &[&str] = &["crates/clients", "crates/daemon/ryeos-ui/src"];

/// The sentences a client must take from the signed entry, never carry.
const SIGNATURE_LITERALS: &[&str] = &["signed by ", "signer not trusted", "untrusted signer"];

const WORDING_ENTRY: &str = "ryeos/ui/signature-wording.yaml";

const SCANNED_DIRS: &[&str] = &[
    "bundles/ryeos-ui/.ryeos/config",
    "bundles/ryeos-ui/.ryeos/views",
    "bundles/ryeos-ui/.ryeos/view_sets",
    "bundles/ryeos-ui/.ryeos/surfaces",
];

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            yaml_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

fn offending_phrases(text: &str) -> Vec<&'static str> {
    let lower = text.to_lowercase();
    FORBIDDEN_PHRASES
        .iter()
        .copied()
        .filter(|phrase| lower.contains(phrase))
        .collect()
}

#[test]
fn the_phrase_list_catches_an_overclaim_and_passes_a_mechanical_sentence() {
    assert_eq!(
        offending_phrases("Verified author. Safe to install."),
        ["verified author", "safe to install"]
    );
    assert!(
        offending_phrases("The signature verifies. Verification failed: signer_revoked.")
            .is_empty()
    );
}

#[test]
fn no_shipped_ui_wording_view_or_surface_overclaims_a_signature() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    for dir in SCANNED_DIRS {
        yaml_files(&root.join(dir), &mut files);
    }
    assert!(!files.is_empty(), "the scan found no files");
    for file in files {
        let text = without_comments(&std::fs::read_to_string(&file).unwrap(), "#");
        let text = if file.ends_with(WORDING_ENTRY) {
            without_bound_sentences(&text)
        } else {
            text
        };
        let hits = offending_phrases(&text);
        assert!(hits.is_empty(), "{} says {hits:?}", file.display());
    }
}

/// The entry's `reviewed by` and `approved by` sentences, each of which names
/// the signed record it is bound to, are the only places those phrases may
/// stand. A sentence with no `binds` stays in the text and fails.
fn without_bound_sentences(text: &str) -> String {
    let mut value: serde_yaml::Value = serde_yaml::from_str(text).unwrap();
    for key in ["reviewed_by", "approved_by"] {
        let bound = value[key]["binds"].as_str().is_some_and(|b| !b.is_empty());
        if bound {
            value.as_mapping_mut().unwrap().remove(key);
        }
    }
    serde_yaml::to_string(&value).unwrap()
}

/// Text with whole-line comments dropped: a comment is not drawn.
fn without_comments(text: &str, marker: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with(marker))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A Rust source without its `#[cfg(test)]` items, which are not shipped
/// text. Only the item the attribute marks is dropped (a `mod`, `fn` or `use`
/// to its closing brace or semicolon); shipped code after a mid-file test
/// block is still scanned.
fn shipped_rust(text: &str) -> String {
    let mut kept = Vec::new();
    let mut depth = 0usize;
    let mut skipping = false;
    let mut opened = false;
    for line in text.lines() {
        if !skipping && line.trim_start().starts_with("#[cfg(test)]") {
            skipping = true;
            opened = false;
            depth = 0;
            continue;
        }
        if skipping {
            for ch in line.chars() {
                match ch {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            if (opened && depth == 0) || (!opened && line.trim_end().ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        kept.push(line);
    }
    without_comments(&kept.join("\n"), "//")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" && name != "target" {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
        {
            out.push(path);
        }
    }
}

/// Phrases and signature sentences a Rust source carries as its own literal.
fn rust_offences(text: &str) -> Vec<&'static str> {
    let shipped = shipped_rust(text);
    let lower = shipped.to_lowercase();
    FORBIDDEN_PHRASES
        .iter()
        .chain(SIGNATURE_LITERALS)
        .copied()
        .filter(|phrase| lower.contains(phrase))
        .collect()
}

#[test]
fn a_planted_literal_beside_a_signature_fails_for_each_pattern() {
    for planted in [
        "let line = format!(\"signed by {signer}\");",
        "let line = \"Signer not trusted\";",
        "let line = \"untrusted signer\";",
        "let line = \"Verified author\";",
        "let line = \"Reviewed by the team\";",
    ] {
        assert!(!rust_offences(planted).is_empty(), "{planted} passes");
    }
    assert!(rust_offences("// signed by a comment\nlet n = \"signed byte limit\";").is_empty());
    assert!(
        rust_offences("fn f() {}\n#[cfg(test)]\nmod t { const A: &str = \"signed by x\"; }")
            .is_empty()
    );
    // A test block in the middle hides only itself: shipped text after it is
    // still scanned.
    let mid = "#[cfg(test)]\nmod t {\n    const A: &str = \"signed by x\";\n}\nfn g() { let _ = \"signed by {s}\"; }";
    assert_eq!(rust_offences(mid), ["signed by "]);
    let attribute_use = "#[cfg(test)]\nuse a::b;\nfn g() { let _ = \"signer not trusted\"; }";
    assert_eq!(rust_offences(attribute_use), ["signer not trusted"]);
}

#[test]
fn no_client_or_ui_source_carries_its_own_signature_sentence() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    for dir in SCANNED_RUST_DIRS {
        rust_files(&root.join(dir), &mut files);
    }
    assert!(files.len() > 50, "the scan found {} files", files.len());
    for file in files {
        let hits = rust_offences(&std::fs::read_to_string(&file).unwrap());
        assert!(hits.is_empty(), "{} says {hits:?}", file.display());
    }
}

#[test]
fn the_release_note_makes_no_overclaim_about_a_signature() {
    let root = ryeos_engine::test_support::workspace_root();
    let text = std::fs::read_to_string(root.join("release-notes/pending.md")).unwrap();
    let hits = offending_phrases(&text);
    assert!(hits.is_empty(), "release-notes/pending.md says {hits:?}");
}
