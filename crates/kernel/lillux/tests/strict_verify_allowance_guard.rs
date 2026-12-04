// clippy.toml bans the Ed25519 library's plain signature check
// (`signature::Verifier::verify`, `VerifyingKey::verify_prehashed`): every
// verification goes through Lillux's strict path. This lists every place the
// ban is lifted, by file and enclosing function, and fails on a new or a
// vanished one. Production has exactly one: inside the strict wrapper, where
// the plain check tells a non-strict-only signature from an invalid one. The
// others are tests that show the library's plain check accepting what the
// strict path refuses.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const ALLOWANCE: &str = "allow(clippy::disallowed_methods)";

/// The one production allowance.
const PRODUCTION: (&str, &str) = ("crates/kernel/lillux/src/crypto/key.rs", "verify");

/// Test functions that plant the plain check on purpose.
const TEST_PLANTS: &[(&str, &str)] = &[(
    "crates/kernel/lillux/src/crypto/key.rs",
    "an_ed25519_signature_valid_only_non_strictly_gets_its_own_code",
)];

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
            if name == "target" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The function an attribute at `offset` belongs to: the next `fn` after it
/// when the attribute sits on an item, else the last `fn` before it.
fn owning_function(text: &str, offset: usize) -> String {
    let name_after = |at: usize| -> String {
        text[at + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    };
    let line_end = text[offset..].find('\n').map_or(text.len(), |n| offset + n);
    let rest = &text[line_end..];
    let next_fn = rest.find("fn ").map(|n| line_end + n);
    let next_brace = rest.find(['{', ';']).map(|n| line_end + n);
    let before = text[..offset].trim_end();
    let attribute_on_item = before.ends_with(']') || before.ends_with('}') || {
        let line_start = text[..offset].rfind('\n').map_or(0, |n| n + 1);
        text[line_start..offset].trim().starts_with("#[")
    };
    match (attribute_on_item, next_fn, next_brace) {
        (true, Some(at), Some(brace)) if at < brace => name_after(at),
        _ => text[..offset]
            .rfind("fn ")
            .map_or_else(|| String::from("<no function>"), name_after),
    }
}

#[test]
fn the_plain_ed25519_check_is_allowed_only_in_the_strict_wrapper_and_listed_test_plants() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let guard = Path::new(file!())
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    let mut found = BTreeSet::new();
    for path in files {
        if path.file_name().and_then(|name| name.to_str()) == Some(guard.as_str()) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains(ALLOWANCE) {
            continue;
        }
        let relative = path
            .strip_prefix(&root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        for (offset, _) in source.match_indices(ALLOWANCE) {
            found.insert((relative.clone(), owning_function(&source, offset)));
        }
    }
    let mut expected: BTreeSet<(String, String)> = TEST_PLANTS
        .iter()
        .map(|(file, function)| (file.to_string(), function.to_string()))
        .collect();
    expected.insert((PRODUCTION.0.to_string(), PRODUCTION.1.to_string()));
    let unlisted: Vec<_> = found.difference(&expected).collect();
    let stale: Vec<_> = expected.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "allowances of the banned plain Ed25519 check changed.\n  new (verify through \
         lillux::crypto::PublicKey::verify instead): {unlisted:#?}\n  listed but gone: \
         {stale:#?}"
    );
}

#[test]
fn an_allowance_is_attributed_to_its_function() {
    let on_item = "#[test]\n#[allow(clippy::disallowed_methods)]\nfn plant() {\n}\n";
    assert_eq!(
        owning_function(on_item, on_item.find("allow(").unwrap()),
        "plant"
    );
    let inside = "fn verify() {\n    #[allow(clippy::disallowed_methods)]\n    let x = {\n        1\n    };\n}\n";
    assert_eq!(
        owning_function(inside, inside.find("allow(").unwrap()),
        "verify"
    );
}
