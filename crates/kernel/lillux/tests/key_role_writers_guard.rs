// Every production call that writes a record binding a public key to a role
// (a signer record, the node's public identity, a remote pin, an
// authorized-key grant, the operator's records, a principal pin, a key link)
// is listed here by file and enclosing function. A key entering a role is
// admitted from Lillux's key-role table at these writers or before them, so
// no new writer lands unseen. A listed writer that no longer exists fails too:
// the list is kept exact.
//
// The writers are found by this search, which the list mirrors:
//   git grep -n -E '\b(write_authorized_key_toml\w*|create_authorized_key_toml\w*|
//     reconcile_authorized_key_toml_scopes_for_subject|write_principal_pin|
//     write_key_link|write_remote_pin|pin_remote|write_public_identity\w*|
//     write_operator_records\w*|record_init_signers|Change::Pin|Change::Succeed|
//     SignerRecord::new)\b' -- crates
// over the production text of each file (the part outside `#[cfg(test)]`
// items), definitions excluded.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// Calls that write a role-bearing key record.
const WRITERS: &[&str] = &[
    "write_authorized_key_toml",
    "create_authorized_key_toml",
    "reconcile_authorized_key_toml_scopes_for_subject",
    "write_principal_pin",
    "write_key_link",
    "write_remote_pin",
    "pin_remote",
    "write_public_identity",
    "write_operator_records",
    "record_init_signers",
    "Change::Pin",
    "Change::Succeed",
    "SignerRecord::new",
];

/// (repository-relative file, enclosing function, writer) of every allowed call.
const ALLOWED: &[(&str, &str, &str)] = &[];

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

/// The writer `name` starts at `offset`, as a whole word with any `\w*`
/// suffix, and is a call or a path use rather than its own definition.
fn writer_at(text: &str, offset: usize, name: &str) -> Option<String> {
    let before = &text[..offset];
    if before
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    if before.trim_end().ends_with("fn") {
        return None;
    }
    let suffix: String = text[offset + name.len()..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.contains("::") && !suffix.is_empty() {
        return None;
    }
    Some(format!("{name}{suffix}"))
}

fn found_writers(root: &Path) -> BTreeSet<(String, String, String)> {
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
        if !WRITERS.iter().any(|name| source.contains(name)) {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for name in WRITERS {
            for (offset, _) in production.match_indices(name) {
                if let Some(writer) = writer_at(&production, offset, name) {
                    found.insert((
                        relative.clone(),
                        enclosing_function(&production, offset),
                        writer,
                    ));
                }
            }
        }
    }
    found
}

#[test]
fn every_production_writer_of_a_role_bearing_key_record_is_listed() {
    let found = found_writers(&repository_root());
    let allowed: BTreeSet<(String, String, String)> = ALLOWED
        .iter()
        .map(|(file, function, writer)| {
            (file.to_string(), function.to_string(), writer.to_string())
        })
        .collect();
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "role-bearing key record writers changed.\n  new writers (admit the key from \
         the key-role table, then list them): {unlisted:#?}\n  listed writers no longer \
         present (remove them from ALLOWED): {stale:#?}"
    );
}

#[test]
fn a_planted_writer_is_found() {
    let planted = "fn plant() {\n    write_key_link(root, key, &stored)?;\n}\n";
    let offset = planted.find("write_key_link").unwrap();
    assert_eq!(
        writer_at(planted, offset, "write_key_link").as_deref(),
        Some("write_key_link")
    );
    assert_eq!(enclosing_function(planted, offset), "plant");
    let definition = "pub fn write_key_link(\n";
    let offset = definition.find("write_key_link").unwrap();
    assert_eq!(writer_at(definition, offset, "write_key_link"), None);
}

/// The principal pin writer judges a record under its owner's row, read from
/// the node's own signer records, never under a row a caller picks.
#[test]
fn the_principal_pin_writer_judges_by_the_records_owner() {
    let relative = "crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs";
    let source =
        std::fs::read_to_string(repository_root().join(relative)).expect("read principal_pin");
    let production = rust_source_text::production_text(relative, &source);
    let start = production
        .find("pub fn write_principal_pin(")
        .expect("write_principal_pin");
    let body = &production[start..];
    let end = body.find("\n}\n").expect("end of write_principal_pin");
    let body = &body[..end];
    assert!(
        body.contains("PrincipalOwnerFacts::load(") && body.contains(".verify_owned(&facts)"),
        "write_principal_pin must load the owner facts and verify with them"
    );
    assert!(
        !body.contains(".verify()"),
        "write_principal_pin must not verify without the owner facts"
    );
}
