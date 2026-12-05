// The Ed25519 library stays inside Lillux. Every other crate holds keys,
// signing keys and signatures as Lillux's opaque types, which carry their
// algorithm, so no crate outside Lillux names the library, its types or its
// constructors, and none parses an algorithm tag by hand.
//
// The rules, each a plain function over (path, text) so a planted text can be
// fed to the same code the repository scan runs:
//   a. `ed25519_dalek` in any Rust source outside Lillux (src, tests,
//      build.rs, examples, benches of every crate, and the top-level trees);
//   b. `ed25519-dalek` (renamed or not, in any dependency table) in any
//      Cargo.toml but Lillux's and the counted exceptions below;
//   c. the library's names imported from `lillux::crypto` (which no longer
//      exports them), directly, in a use list, nested, or by glob;
//   d. in production text only (test modules and test files excluded), with no
//      allowlist: an `ed25519:` tag parse, and the library constructors
//      `VerifyingKey::from_bytes`, `SigningKey::from_bytes`,
//      `Signature::from_bytes` and `Signature::from_slice`. Keys go through
//      `PublicKey::parse` or `admit_tagged`, signatures through `KeySignature`
//      and `TaggedSignature`.
//   e. in production text only: a raw `.insert(` on a state `TrustStore` (the
//      map of node keys that verifies signed refs). Production inserts go
//      through `ryeos_state::refs::insert_node_key`, which refuses a key whose
//      algorithm the node role does not admit; the map's own file is the one
//      place that may insert.
//
// The production text of a file is what the shared `rust_source_text` helper
// returns: the file with its `#[cfg(test)]` items blanked.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The only directory that may use the Ed25519 library.
const LILLUX_DIR: &str = "crates/kernel/lillux/";

/// Lillux's own manifest, which declares the library.
const LILLUX_MANIFEST: &str = "crates/kernel/lillux/Cargo.toml";

/// The workspace manifest declares the shared dependency version and its
/// build profile overrides; no crate gets the library from it by itself.
const WORKSPACE_MANIFEST: &str = "Cargo.toml";

/// The manifests, besides Lillux's, that keep an `ed25519-dalek` line. Their
/// source does not use the library. The list is exact: a manifest that gains
/// the line fails the scan, and one that loses it must leave this list.
const MANIFEST_EXCEPTIONS: &[&str] = &[
    "crates/clients/terminal/Cargo.toml",
    "crates/engine/ryeos-runtime/Cargo.toml",
];

/// Names `lillux::crypto` no longer exports.
const REMOVED_NAMES: &[&str] = &[
    "VerifyingKey",
    "SigningKey",
    "Signature",
    "Signer",
    "Verifier",
    "DecodePrivateKey",
    "DecodePublicKey",
    "EncodePrivateKey",
    "EncodePublicKey",
    "verify_ed25519",
    "generate_signing_key",
    "signing_key_from_seed",
    "fingerprint",
];

/// Library constructors that production code outside Lillux must not call.
const LIBRARY_CONSTRUCTORS: &[&str] = &[
    "VerifyingKey::from_bytes",
    "SigningKey::from_bytes",
    "Signature::from_bytes",
    "Signature::from_slice",
];

/// Tag-prefix tests that read an algorithm tag by hand.
const TAG_PREFIX_CALLS: &[&str] = &[
    "strip_prefix(\"ed25519:\")",
    "starts_with(\"ed25519:\")",
    "strip_prefix(\"p256:\")",
    "starts_with(\"p256:\")",
];

/// The file that defines the state trust store and its checked insert.
const TRUST_STORE_HELPER_FILE: &str = "crates/state/ryeos-state/src/refs.rs";

const SKIPPED_DIRS: &[&str] = &["target", ".git", ".worktrees", ".tmp", "node_modules"];

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn line_at(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

/// Offsets of `needle` in `text` that do not continue an identifier on the left.
fn word_starts<'a>(text: &'a str, needle: &'a str) -> impl Iterator<Item = usize> + 'a {
    text.match_indices(needle)
        .map(|(offset, _)| offset)
        .filter(move |offset| *offset == 0 || !is_identifier_byte(text.as_bytes()[offset - 1]))
}

fn in_lillux(path: &str) -> bool {
    path.starts_with(LILLUX_DIR)
}

/// Whether `path` is a test file: under a `tests` directory, or named like a
/// test module's file.
fn is_test_file(path: &str) -> bool {
    let mut parts: Vec<&str> = path.split('/').collect();
    let name = parts.pop().unwrap_or("");
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    parts.contains(&"tests")
        || stem == "tests"
        || stem.ends_with("_tests")
        || stem.ends_with("_test")
}

/// Rule a: the library named anywhere in Rust source outside Lillux.
fn library_name_findings(path: &str, text: &str) -> Vec<String> {
    if in_lillux(path) {
        return Vec::new();
    }
    text.match_indices("ed25519_dalek")
        .map(|(offset, _)| {
            format!(
                "{path}:{}: names the Ed25519 library; only crates/kernel/lillux may \
                 (hold PublicKey, Ed25519SigningKey and KeySignature instead)",
                line_at(text, offset)
            )
        })
        .collect()
}

/// The `}` that closes the `{` at `open`, or the end of the text.
fn group_end(text: &str, open: usize) -> usize {
    let mut depth = 0_i64;
    for (index, byte) in text.bytes().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return index;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// Rule c: the library's names imported from `lillux::crypto`.
fn removed_import_findings(path: &str, text: &str) -> Vec<String> {
    if in_lillux(path) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let bytes = text.as_bytes();
    for at in word_starts(text, "crypto::") {
        let before = text[..at].trim_end();
        let from_lillux = before.ends_with("lillux::") || before.ends_with("lillux::{");
        let rest = at + "crypto::".len();
        let mut flag = |offset: usize, what: &str| {
            findings.push(format!(
                "{path}:{}: imports {what} from lillux::crypto, which no longer exports \
                 the Ed25519 library's names",
                line_at(text, offset)
            ));
        };
        match bytes.get(rest) {
            Some(b'*') if from_lillux => flag(rest, "everything by glob"),
            Some(b'{') => {
                let end = group_end(text, rest);
                let mut index = rest + 1;
                let mut previous = b'{';
                while index < end {
                    let byte = bytes[index];
                    if is_identifier_byte(byte) {
                        let start = index;
                        while index < end && is_identifier_byte(bytes[index]) {
                            index += 1;
                        }
                        let word = &text[start..index];
                        if REMOVED_NAMES.contains(&word) {
                            flag(start, &format!("`{word}`"));
                        }
                        previous = b'a';
                        continue;
                    }
                    if byte == b'*' && from_lillux && matches!(previous, b'{' | b',') {
                        flag(index, "everything by glob");
                    }
                    if !byte.is_ascii_whitespace() {
                        previous = byte;
                    }
                    index += 1;
                }
            }
            Some(byte) if is_identifier_byte(*byte) => {
                let mut end = rest;
                while end < bytes.len() && is_identifier_byte(bytes[end]) {
                    end += 1;
                }
                let word = &text[rest..end];
                if REMOVED_NAMES.contains(&word) {
                    flag(rest, &format!("`{word}`"));
                }
            }
            _ => {}
        }
    }
    findings
}

/// Whether the `split_once` call at `at` splits on a colon.
fn splits_on_colon(text: &str, at: usize) -> bool {
    let after = &text[at + "split_once(".len()..];
    let Some(end) = after.find(')') else {
        return false;
    };
    matches!(after[..end].trim(), "':'" | "\":\"")
}

/// Rule d: hand-parsed algorithm tags and library constructors in production
/// text. `production` is the file's production text, line for line.
/// Rule e: a raw `.insert(` on a variable bound to `TrustStore::new()`.
fn trust_store_insert_findings(path: &str, production: &str) -> Vec<String> {
    if path == TRUST_STORE_HELPER_FILE {
        return Vec::new();
    }
    let mut names = BTreeSet::new();
    for (offset, _) in production.match_indices("TrustStore::new()") {
        let line_start = production[..offset].rfind('\n').map_or(0, |at| at + 1);
        let line = &production[line_start..offset];
        if let Some(after) = line.trim_start().strip_prefix("let mut ") {
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                names.insert(name);
            }
        }
    }
    let mut findings = Vec::new();
    for name in names {
        let call = format!("{name}.insert(");
        for offset in word_starts(production, &call) {
            findings.push(format!(
                "{path}:{}: inserts into the state trust store with a raw {call}; use \
                 ryeos_state::refs::insert_node_key, which refuses a key the node role \
                 does not admit",
                line_at(production, offset)
            ));
        }
    }
    findings
}

fn production_findings(path: &str, production: &str) -> Vec<String> {
    if in_lillux(path) {
        return Vec::new();
    }
    let mut findings = library_name_findings(path, production);
    findings.extend(trust_store_insert_findings(path, production));
    for call in TAG_PREFIX_CALLS {
        for (offset, _) in production.match_indices(*call) {
            findings.push(format!(
                "{path}:{}: parses an algorithm tag by hand with {call}; read a key with \
                 PublicKey::parse or lillux::crypto::admit_tagged and a signature with \
                 KeySignature or TaggedSignature",
                line_at(production, offset)
            ));
        }
    }
    let lines: Vec<&str> = production.lines().collect();
    for (offset, _) in production.match_indices("split_once(") {
        if !splits_on_colon(production, offset) {
            continue;
        }
        let line = line_at(production, offset);
        let from = line.saturating_sub(4);
        let to = (line + 3).min(lines.len());
        let window = lines[from..to].join("\n").to_ascii_lowercase();
        if window.contains("ed25519") || window.contains("algorithm") {
            findings.push(format!(
                "{path}:{line}: splits a key or signature algorithm tag on ':' by hand; \
                 read a key with PublicKey::parse or lillux::crypto::admit_tagged and a \
                 signature with KeySignature or TaggedSignature"
            ));
        }
    }
    for constructor in LIBRARY_CONSTRUCTORS {
        for offset in word_starts(production, constructor) {
            findings.push(format!(
                "{path}:{}: calls the Ed25519 library constructor {constructor}; build keys \
                 with PublicKey::from_raw or parse and signatures with KeySignature::from_bytes",
                line_at(production, offset)
            ));
        }
    }
    findings
}

/// Every rule that applies to one Rust source file.
fn rust_file_findings(path: &str, text: &str) -> Vec<String> {
    if in_lillux(path) {
        return Vec::new();
    }
    let mut findings = library_name_findings(path, text);
    findings.extend(removed_import_findings(path, text));
    if !is_test_file(path) {
        let production = rust_source_text::production_text(path, text);
        findings.extend(production_findings(path, &production));
    }
    findings
}

/// The lines of a manifest that name the library, with their line numbers.
fn manifest_mentions(path: &str, text: &str) -> Vec<usize> {
    let workspace = path == WORKSPACE_MANIFEST;
    let mut table = String::new();
    let mut lines = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            table = trimmed.to_string();
        }
        if !(trimmed.contains("ed25519-dalek") || trimmed.contains("ed25519_dalek")) {
            continue;
        }
        if workspace {
            let declaration =
                table == "[workspace.dependencies]" && trimmed.starts_with("ed25519-dalek = ");
            let profile =
                table.starts_with("[profile.") && table.ends_with(".package.ed25519-dalek]");
            if declaration || profile {
                continue;
            }
        }
        lines.push(index + 1);
    }
    lines
}

/// Rule b over every manifest of the repository, as (path, text) pairs.
fn manifest_findings(manifests: &[(String, String)], exceptions: &[&str]) -> Vec<String> {
    let mut findings = Vec::new();
    let mut seen_exceptions = BTreeSet::new();
    for (path, text) in manifests {
        if path == LILLUX_MANIFEST {
            continue;
        }
        let mentions = manifest_mentions(path, text);
        if mentions.is_empty() {
            continue;
        }
        if exceptions.contains(&path.as_str()) {
            seen_exceptions.insert(path.as_str());
            continue;
        }
        for line in mentions {
            findings.push(format!(
                "{path}:{line}: depends on ed25519-dalek (possibly renamed); only \
                 crates/kernel/lillux and the counted exceptions may"
            ));
        }
    }
    for exception in exceptions {
        if !seen_exceptions.contains(exception) {
            findings.push(format!(
                "{exception}: listed as a counted ed25519-dalek exception but its manifest \
                 no longer names it; remove it from MANIFEST_EXCEPTIONS"
            ));
        }
    }
    findings
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn collect(dir: &Path, rust: &mut Vec<PathBuf>, manifests: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            if !SKIPPED_DIRS.contains(&name.as_ref()) {
                collect(&path, rust, manifests);
            }
        } else if name.ends_with(".rs") {
            rust.push(path);
        } else if name == "Cargo.toml" {
            manifests.push(path);
        }
    }
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("file under the root")
        .to_string_lossy()
        .into_owned()
}

fn read_lossy(path: &Path) -> String {
    let bytes =
        std::fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn the_ed25519_library_stays_inside_lillux() {
    let root = repository_root();
    let mut rust = Vec::new();
    let mut manifest_paths = Vec::new();
    collect(&root, &mut rust, &mut manifest_paths);
    assert!(
        rust.len() > 500 && manifest_paths.len() > 20,
        "the scan found only {} Rust files and {} manifests under {}",
        rust.len(),
        manifest_paths.len(),
        root.display()
    );

    let mut findings = BTreeSet::new();
    for path in &rust {
        let label = relative(&root, path);
        findings.extend(rust_file_findings(&label, &read_lossy(path)));
    }
    let manifests: Vec<(String, String)> = manifest_paths
        .iter()
        .map(|path| (relative(&root, path), read_lossy(path)))
        .collect();
    findings.extend(manifest_findings(&manifests, MANIFEST_EXCEPTIONS));

    assert!(
        findings.is_empty(),
        "the Ed25519 library escaped Lillux:\n  {}",
        findings.into_iter().collect::<Vec<_>>().join("\n  ")
    );
}

#[test]
fn the_counted_manifest_exceptions_are_exactly_two() {
    assert_eq!(
        MANIFEST_EXCEPTIONS,
        [
            "crates/clients/terminal/Cargo.toml",
            "crates/engine/ryeos-runtime/Cargo.toml",
        ],
        "the ed25519-dalek manifest exceptions are counted; changing the list is a \
         decision, not a fix for a failing scan"
    );
}

fn manifest(path: &str, text: &str) -> (String, String) {
    (path.to_string(), text.to_string())
}

fn exception_manifests() -> Vec<(String, String)> {
    vec![
        manifest(
            "crates/clients/terminal/Cargo.toml",
            "[dependencies]\ned25519-dalek = { workspace = true }\n",
        ),
        manifest(
            "crates/engine/ryeos-runtime/Cargo.toml",
            "[dependencies]\ned25519-dalek = { workspace = true }\n",
        ),
        manifest(
            "Cargo.toml",
            "[workspace.dependencies]\ned25519-dalek = \"2\"\n\n[profile.dev.package.ed25519-dalek]\nopt-level = 3\n",
        ),
    ]
}

const SOURCE: &str = "crates/some/src/lib.rs";

#[test]
fn plant_a_source_use_of_the_library_is_refused() {
    let found = rust_file_findings(SOURCE, "fn f() {}\nuse ed25519_dalek::SigningKey;\n");
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("crates/some/src/lib.rs:2:")),
        "{found:?}"
    );
    // The same line in a test file, a build script and an example is refused too.
    for path in [
        "crates/some/tests/t.rs",
        "crates/some/build.rs",
        "crates/some/examples/e.rs",
        "crates/some/benches/b.rs",
        "tests/e2e/x/support/lib.rs",
    ] {
        assert!(
            !rust_file_findings(path, "use ed25519_dalek::SigningKey;\n").is_empty(),
            "{path}"
        );
    }
    // Lillux itself is where the library lives.
    assert!(
        rust_file_findings(
            "crates/kernel/lillux/src/x.rs",
            "use ed25519_dalek::SigningKey;\n"
        )
        .is_empty()
    );
}

#[test]
fn plant_a_third_manifest_naming_the_library_is_refused() {
    assert!(manifest_findings(&exception_manifests(), MANIFEST_EXCEPTIONS).is_empty());

    let mut third = exception_manifests();
    third.push(manifest(
        "crates/some/Cargo.toml",
        "[dev-dependencies]\ned25519-dalek = \"2\"\n",
    ));
    let found = manifest_findings(&third, MANIFEST_EXCEPTIONS);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/some/Cargo.toml:2:"),
        "{found:?}"
    );

    let mut targeted = exception_manifests();
    targeted.push(manifest(
        "crates/other/Cargo.toml",
        "[target.'cfg(unix)'.dependencies]\ned25519-dalek = { workspace = true }\n",
    ));
    assert_eq!(manifest_findings(&targeted, MANIFEST_EXCEPTIONS).len(), 1);
}

#[test]
fn plant_a_renamed_package_line_is_refused() {
    let mut renamed = exception_manifests();
    renamed.push(manifest(
        "crates/some/Cargo.toml",
        "[dependencies]\nsigner = { package = \"ed25519-dalek\", version = \"2\" }\n",
    ));
    let found = manifest_findings(&renamed, MANIFEST_EXCEPTIONS);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/some/Cargo.toml:2:"),
        "{found:?}"
    );
}

#[test]
fn plant_a_workspace_dependency_outside_the_declaration_is_refused() {
    let mut workspace = exception_manifests();
    workspace.retain(|(path, _)| path != "Cargo.toml");
    workspace.push(manifest(
        "Cargo.toml",
        "[workspace.dependencies]\ned25519-dalek = \"2\"\n\n[dependencies]\ned25519-dalek = { workspace = true }\n",
    ));
    assert_eq!(manifest_findings(&workspace, MANIFEST_EXCEPTIONS).len(), 1);
}

#[test]
fn plant_an_exception_that_lost_its_line_is_refused() {
    let mut fewer = exception_manifests();
    fewer.retain(|(path, _)| path != "crates/engine/ryeos-runtime/Cargo.toml");
    fewer.push(manifest(
        "crates/engine/ryeos-runtime/Cargo.toml",
        "[dependencies]\nserde = \"1\"\n",
    ));
    let found = manifest_findings(&fewer, MANIFEST_EXCEPTIONS);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("remove it from MANIFEST_EXCEPTIONS"),
        "{found:?}"
    );
}

#[test]
fn plant_a_glob_re_import_is_refused() {
    let found = removed_import_findings(SOURCE, "use lillux::crypto::*;\n");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/some/src/lib.rs:1:"),
        "{found:?}"
    );
    assert_eq!(
        removed_import_findings(SOURCE, "use lillux::{crypto::*, sha256_hex};\n").len(),
        1
    );
    assert_eq!(
        removed_import_findings(SOURCE, "use lillux::crypto::{key::PublicKey, *};\n").len(),
        1
    );
    // A glob of a submodule is not a glob of the crypto module.
    assert!(removed_import_findings(SOURCE, "use lillux::crypto::key::*;\n").is_empty());
}

#[test]
fn plant_a_removed_name_import_is_refused() {
    for name in REMOVED_NAMES {
        let direct = format!("use lillux::crypto::{name};\n");
        assert_eq!(
            removed_import_findings(SOURCE, &direct).len(),
            1,
            "{direct}"
        );
        let listed = format!("use lillux::crypto::{{PublicKey, {name}}};\n");
        assert_eq!(
            removed_import_findings(SOURCE, &listed).len(),
            1,
            "{listed}"
        );
    }
    let inline = "fn f(k: &lillux::crypto::SigningKey) {}\n";
    assert_eq!(removed_import_findings(SOURCE, inline).len(), 1);
    let found = removed_import_findings(SOURCE, "use lillux::crypto::SigningKey;\n");
    assert!(
        found[0].starts_with("crates/some/src/lib.rs:1:"),
        "{found:?}"
    );
}

#[test]
fn plant_a_nested_import_of_a_removed_name_is_refused() {
    let nested = "use lillux::crypto::{key::PublicKey, Signature};\n";
    assert_eq!(removed_import_findings(SOURCE, nested).len(), 1);
    let renamed = "use lillux::crypto::{key::{PublicKey, KeySignature}, Signature as Sig};\n";
    assert_eq!(removed_import_findings(SOURCE, renamed).len(), 1);
    let multi_line = "use lillux::crypto::{\n    PublicKey,\n    Verifier,\n};\n";
    let found = removed_import_findings(SOURCE, multi_line);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/some/src/lib.rs:3:"),
        "{found:?}"
    );
    let through_lillux = "use lillux::{crypto::{Ed25519SigningKey, Signer}, sha256_hex};\n";
    assert_eq!(removed_import_findings(SOURCE, through_lillux).len(), 1);
}

#[test]
fn the_opaque_names_are_not_refused() {
    let clean = "use lillux::crypto::{self, Ed25519SigningKey, Fingerprint, KeyAlgorithm, \
                 KeySignature, PublicKey, TaggedSignature, admit_tagged, role};\n\
                 use lillux::crypto::key::PublicKey as Key;\n\
                 fn f(s: lillux::crypto::KeySignature) {}\n\
                 fn g() { let _ = crypto::generate_random_bytes::<8>(); }\n";
    assert!(rust_file_findings(SOURCE, clean).is_empty());
}

#[test]
fn plant_a_hand_parsed_tag_in_production_text_is_refused() {
    let found = rust_file_findings(
        SOURCE,
        "fn key(s: &str) {\n    if let Some(b) = s.strip_prefix(\"ed25519:\") { drop(b); }\n}\n",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("crates/some/src/lib.rs:2:"),
        "{found:?}"
    );

    let split =
        "fn algorithm(tag: &str) {\n    let (algorithm, rest) = tag.split_once(':').unwrap();\n}\n";
    assert_eq!(rust_file_findings(SOURCE, split).len(), 1);
    let on_ed25519 =
        "fn f(s: &str) {\n    // an ed25519 key\n    let _ = s.split_once(\":\");\n}\n";
    assert_eq!(rust_file_findings(SOURCE, on_ed25519).len(), 1);
    // A colon split that has nothing to do with an algorithm tag is left alone.
    let item_ref = "fn f(r: &str) {\n    let (kind, id) = r.split_once(':').unwrap();\n}\n";
    assert!(rust_file_findings(SOURCE, item_ref).is_empty());
}

#[test]
fn plant_a_library_constructor_in_production_text_is_refused() {
    for call in [
        "VerifyingKey::from_bytes(&b)",
        "SigningKey::from_bytes(&seed)",
        "Signature::from_bytes(&s)",
        "Signature::from_slice(&s)",
        "some::path::VerifyingKey::from_bytes(&b)",
    ] {
        let text = format!("fn f() {{\n    let _ = {call};\n}}\n");
        let found = rust_file_findings(SOURCE, &text);
        assert_eq!(found.len(), 1, "{call}: {found:?}");
        assert!(
            found[0].starts_with("crates/some/src/lib.rs:2:"),
            "{found:?}"
        );
    }
    // The opaque types' own constructors share the suffix and are not refused.
    let opaque = "fn f() {\n    let _ = Ed25519SigningKey::from_seed(&s);\n    \
                  let _ = KeySignature::from_bytes(&s);\n    let _ = PublicKey::from_raw(a, &b);\n}\n";
    assert!(rust_file_findings(SOURCE, opaque).is_empty());
}

#[test]
fn plant_the_library_path_in_production_text_is_refused_without_an_allowlist() {
    let production = "fn f() {\n    let _ = ed25519_dalek::SigningKey::generate(&mut rng);\n}\n";
    let found = production_findings(SOURCE, production);
    assert!(!found.is_empty(), "{found:?}");
    assert!(
        found
            .iter()
            .all(|f| f.starts_with("crates/some/src/lib.rs:2:")),
        "{found:?}"
    );
}

#[test]
fn a_tag_parse_inside_a_test_module_is_not_refused_by_the_production_rule() {
    let in_tests = "fn f() {}\n\n#[cfg(test)]\nmod tests {\n    fn t(s: &str) {\n        \
                    let _ = s.strip_prefix(\"ed25519:\");\n        \
                    let _ = VerifyingKey::from_bytes(&[0; 32]);\n    }\n}\n";
    assert!(
        rust_file_findings(SOURCE, in_tests).is_empty(),
        "{:?}",
        rust_file_findings(SOURCE, in_tests)
    );

    // The same statement in production text is refused.
    let in_production = "fn f(s: &str) {\n    let _ = s.strip_prefix(\"ed25519:\");\n}\n\n#[cfg(test)]\nmod tests {\n}\n";
    assert_eq!(rust_file_findings(SOURCE, in_production).len(), 1);

    // A test file is excluded from the production rule, not from the library rule.
    let in_test_file = "fn t(s: &str) {\n    let _ = s.strip_prefix(\"ed25519:\");\n}\n";
    assert!(rust_file_findings("crates/some/tests/t.rs", in_test_file).is_empty());
    assert!(
        !rust_file_findings("crates/some/tests/t.rs", "use ed25519_dalek::Signature;\n").is_empty()
    );
}

#[test]
fn plant_a_raw_trust_store_insert_in_production_text_is_refused() {
    let planted = "fn open() {\n    let mut head_trust = ryeos_state::refs::TrustStore::new();\n    head_trust.insert(fp, key);\n}\n";
    let findings = rust_file_findings(SOURCE, planted);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("raw head_trust.insert(") && f.contains("insert_node_key")),
        "{findings:?}"
    );
    assert!(rust_file_findings(TRUST_STORE_HELPER_FILE, planted).is_empty());
    let checked = "fn open() {\n    let mut head_trust = ryeos_state::refs::TrustStore::new();\n    ryeos_state::refs::insert_node_key(&mut head_trust, fp, key)?;\n}\n";
    assert!(rust_file_findings(SOURCE, checked).is_empty());
}

#[test]
fn a_raw_trust_store_insert_inside_a_test_module_is_not_refused() {
    let planted = "#[cfg(test)]\nmod tests {\n    fn t() {\n        let mut trust = TrustStore::new();\n        trust.insert(fp, key);\n    }\n}\n";
    assert!(rust_file_findings(SOURCE, planted).is_empty());
}
