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
fn the_release_notes_make_no_overclaim_about_a_signature() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = vec![root.join("release-notes/pending.md")];
    // Every other shipped release-notes file counts too.
    for entry in std::fs::read_dir(root.join("release-notes")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "md") && !files.contains(&path) {
            files.push(path);
        }
    }
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let hits = offending_phrases(&text);
        assert!(hits.is_empty(), "{} says {hits:?}", file.display());
        // A release note is never a field bound to a signed review or
        // approval record, so these two stand nowhere in it.
        let lower = text.to_lowercase();
        for outright in ["reviewed by", "approved by"] {
            assert!(
                !lower.contains(outright),
                "{} says {outright}",
                file.display()
            );
        }
    }
}

/// The string literals of a Rust source's shipped text: ordinary `"..."`
/// strings (with escapes and line continuations) and raw `r"..."` /
/// `r#"..."#` strings. Comments and `#[cfg(test)]` items are already gone.
fn string_literals(shipped: &str) -> Vec<String> {
    let chars: Vec<char> = shipped.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        // A character literal such as '"' must not open a string.
        if chars[i] == '\'' && i + 2 < chars.len() && chars[i + 2] == '\'' && chars[i + 1] != '\\' {
            i += 3;
            continue;
        }
        if chars[i] == 'r' && (i == 0 || !chars[i - 1].is_alphanumeric() && chars[i - 1] != '_') {
            let mut j = i + 1;
            let mut hashes = 0;
            while j < chars.len() && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < chars.len() && chars[j] == '"' {
                let close: String = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                let rest: String = chars[j + 1..].iter().collect();
                match rest.find(&close) {
                    Some(end) => {
                        out.push(rest[..end].to_owned());
                        i = j + 1 + rest[..end].chars().count() + close.chars().count();
                        continue;
                    }
                    None => break,
                }
            }
        }
        if chars[i] == '"' {
            let mut text = String::new();
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    text.push(chars[i + 1]);
                    i += 2;
                } else {
                    text.push(chars[i]);
                    i += 1;
                }
            }
            out.push(text);
        }
        i += 1;
    }
    out
}

/// Phrases of the list found in `text` as whole words: `uncertified` and
/// `SelfCertified` identifiers do not hit `certified`, and `trusted authority`
/// does not hit `trusted author`.
fn whole_word_phrases(text: &str) -> Vec<&'static str> {
    let lower = text.to_lowercase();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    FORBIDDEN_PHRASES
        .iter()
        .copied()
        .filter(|phrase| {
            lower.match_indices(phrase).any(|(at, _)| {
                !word(lower[..at].chars().next_back())
                    && !word(lower[at + phrase.len()..].chars().next())
            })
        })
        .collect()
}

/// Engine and state strings that name a check, not a person, and still
/// contain a phrase of the list as a word. Each says what the phrase names.
/// An entry no string uses any more fails the scan, so the list cannot rot.
const ENGINE_STRINGS_NAMING_A_CHECK: &[(&str, &str, &str)] = &[
    (
        "verified identity",
        "differ from verified identity",
        "the content identity (digest) a recipe was admitted under, not a person",
    ),
    (
        "verified identity",
        "contradicts its verified identity",
        "the descriptor document's admitted identity (digest), not a person",
    ),
    (
        "verified identity",
        "admitted verified identity",
        "a command's admitted identity (digest), not a person",
    ),
    (
        "endorsed as",
        "cannot be endorsed as a standing",
        "a refusal that an endorsement kind is not a standing grant, not a claim about a person",
    ),
    (
        "certified",
        "exceeds the certified",
        "a provider spend ceiling the spend verifier derived, not a person",
    ),
    (
        "is safe",
        "if it is safe",
        "a retry-idempotence instruction to a graph author, not a claim about a signer",
    ),
];

#[test]
fn the_phrase_scan_reads_whole_words_and_string_literals_only() {
    assert_eq!(
        string_literals("let a = \"one\";\nlet b = r#\"th\"ree\"#;\nlet c = '\"';"),
        ["one", "th\"ree"]
    );
    assert_eq!(
        whole_word_phrases("a verified identity of x; SelfCertified; trusted authority"),
        ["verified identity"]
    );
    assert!(whole_word_phrases("uncertified, untrustworthy, SELF_CERTIFIED_AUTH").is_empty());
    assert_eq!(whole_word_phrases("Reviewed by the team"), ["reviewed by"]);
}

#[test]
fn no_crate_ships_a_string_that_overclaims_a_signature() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the scan found {} files", files.len());
    let mut used = vec![false; ENGINE_STRINGS_NAMING_A_CHECK.len()];
    for file in files {
        let shipped = shipped_rust(&std::fs::read_to_string(&file).unwrap());
        for literal in string_literals(&shipped) {
            for phrase in whole_word_phrases(&literal) {
                let allowed =
                    ENGINE_STRINGS_NAMING_A_CHECK
                        .iter()
                        .position(|(allowed, fragment, _)| {
                            *allowed == phrase && literal.to_lowercase().contains(fragment)
                        });
                match allowed {
                    Some(at) => used[at] = true,
                    None => panic!(
                        "{} has a string saying `{phrase}`: {literal:?}",
                        file.display()
                    ),
                }
            }
        }
    }
    for (at, (phrase, fragment, _)) in ENGINE_STRINGS_NAMING_A_CHECK.iter().enumerate() {
        assert!(
            used[at],
            "no string uses the allowance for `{phrase}` near `{fragment}`"
        );
    }
}

#[test]
fn a_planted_overclaim_in_a_daemon_crate_string_fails_the_whole_tree_scan() {
    let planted = "fn f() { let _ = \"the author is a verified author\"; }";
    let literals = string_literals(&shipped_rust(planted));
    let hits: Vec<&str> = literals
        .iter()
        .flat_map(|l| whole_word_phrases(l))
        .collect();
    assert_eq!(hits, ["verified author"]);
    assert!(
        !ENGINE_STRINGS_NAMING_A_CHECK
            .iter()
            .any(|(phrase, _, _)| *phrase == "verified author")
    );
}
