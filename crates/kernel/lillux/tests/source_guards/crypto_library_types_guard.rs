// The Ed25519 library stays inside Lillux. Every other crate holds keys,
// signing keys and signatures as Lillux's opaque types, which carry their
// algorithm, so no crate outside Lillux names the library or its types, and
// none parses an algorithm tag by hand.
//
// The rules, each a plain function over (path, text) so a planted text can be
// fed to the same code the repository scan runs:
//   a. `ed25519_dalek` in any Rust source outside Lillux (src, tests,
//      build.rs, examples, benches of every crate, and the top-level trees);
//   b. `ed25519-dalek` in any Cargo.toml (dependency tables, renamed
//      packages, dev-dependencies) but Lillux's and the workspace manifest's
//      shared declaration; there is no exception list;
//   c. the library's names imported from `lillux::crypto` (which no longer
//      exports them), directly, in a use list, nested, or by glob, and the
//      library's signature and pkcs8 traits by any path;
//   d. in production text only (test modules and test files excluded), with
//      no allowlist: an `ed25519:` or `p256:` tag read by hand, and the
//      library constructors `VerifyingKey::from_bytes`,
//      `SigningKey::from_bytes`, `Signature::from_bytes` and
//      `Signature::from_slice`. Keys go through `PublicKey::parse` or
//      `parse_ed25519`, signatures through `TaggedSignature::parse` or
//      `parse_ed25519`.
//   e. in production text only: every call of `Ed25519SigningKey::from_seed`
//      or `signing_key_from_seed` (the only ways to build a key from raw seed
//      bytes) is on the pinned list below by file, enclosing function and
//      reason. A call not on the list is refused; a listed call that is gone
//      is reported stale. A signing key leaves its type only through
//      `to_pkcs8_pem` or `to_pkcs8_der` (there is no seed getter).

use std::path::{Path, PathBuf};

use super::rust_source_text;

/// The only directory that may use the Ed25519 library.
const LILLUX_DIR: &str = "crates/kernel/lillux/";

/// Lillux's own manifest, which declares the library.
const LILLUX_MANIFEST: &str = "crates/kernel/lillux/Cargo.toml";

/// The workspace manifest declares the shared dependency version and its build
/// profile overrides; no crate gets the library from it by itself.
const WORKSPACE_MANIFEST: &str = "Cargo.toml";

/// Names `lillux::crypto` no longer exports, and the library's traits.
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
];

/// Library constructors that production code outside Lillux must not call.
const LIBRARY_CONSTRUCTORS: &[&str] = &[
    "VerifyingKey::from_bytes",
    "SigningKey::from_bytes",
    "Signature::from_bytes",
    "Signature::from_slice",
];

/// Tag reads by hand: a prefix test or strip of an algorithm tag.
const TAG_PREFIX_CALLS: &[&str] = &[
    "strip_prefix(\"ed25519:\")",
    "starts_with(\"ed25519:\")",
    "trim_start_matches(\"ed25519:\")",
    "strip_prefix(\"p256:\")",
    "starts_with(\"p256:\")",
    "trim_start_matches(\"p256:\")",
];

const SKIPPED_DIRS: &[&str] = &["target", "node_modules", ".git", "vendor"];
const SCANNED_ROOTS: &[&str] = &["crates", "tests", "integrations", "bundles", "examples"];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if !SKIPPED_DIRS.contains(&name) {
                files(&path, out);
            }
        } else {
            out.push(path);
        }
    }
}

/// A file that is test code as a whole, which rule d leaves alone.
fn is_test_file(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    relative.contains("/tests/")
        || relative.contains("/benches/")
        || relative.contains("/examples/")
        || relative.starts_with("tests/")
        || relative.starts_with("examples/")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name == "build.rs"
        || name.starts_with("test_support")
        || relative.contains("/test_support/")
}

fn word_before(text: &str, offset: usize) -> bool {
    text[..offset]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// Rule a over one Rust source.
fn library_named(relative: &str, text: &str) -> Vec<String> {
    if relative.starts_with(LILLUX_DIR) {
        return Vec::new();
    }
    text.match_indices("ed25519_dalek")
        .map(|_| format!("{relative}: names ed25519_dalek"))
        .collect()
}

/// Rule b over one manifest.
fn manifest_names_library(relative: &str, text: &str) -> Option<String> {
    let allowed = relative == LILLUX_MANIFEST || relative == WORKSPACE_MANIFEST;
    (!allowed && text.contains("ed25519-dalek"))
        .then(|| format!("{relative}: depends on ed25519-dalek"))
}

/// Rule c over one Rust source: a `use` of `lillux::crypto` that names a
/// removed name, or takes the module by glob.
fn removed_names_imported(relative: &str, text: &str) -> Vec<String> {
    if relative.starts_with(LILLUX_DIR) {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find("lillux::crypto::") {
        let start = from + at;
        from = start + 1;
        let rest = &text[start + "lillux::crypto::".len()..];
        let tail: String = rest.chars().take(2000).collect();
        if tail.starts_with('*') {
            found.push(format!("{relative}: glob import of lillux::crypto"));
            continue;
        }
        // A path use: `lillux::crypto::Name`, or a braced list `{A, B}`
        // that may span lines.
        let list = if let Some(inner) = tail.strip_prefix('{') {
            inner.split('}').next().unwrap_or("").to_string()
        } else {
            tail.chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        };
        for name in list.split(',') {
            let name = name.trim();
            let name = name.split(" as ").next().unwrap_or(name).trim();
            if REMOVED_NAMES.contains(&name) {
                found.push(format!("{relative}: imports {name} from lillux::crypto"));
            }
        }
    }
    found
}

/// Rule d over one Rust source's production text.
fn hand_parses(relative: &str, production: &str) -> Vec<String> {
    if relative.starts_with(LILLUX_DIR) || is_test_file(relative) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for call in TAG_PREFIX_CALLS {
        for _ in production.match_indices(call) {
            found.push(format!(
                "{relative}: reads an algorithm tag by hand ({call})"
            ));
        }
    }
    for name in LIBRARY_CONSTRUCTORS {
        for (offset, _) in production.match_indices(name) {
            if !word_before(production, offset) {
                found.push(format!("{relative}: calls the library constructor {name}"));
            }
        }
    }
    found
}

/// One pinned seed constructor: a production call of `from_seed` or
/// `signing_key_from_seed` in `function` of `path`, and why it may exist.
struct SeedCaller {
    path: &'static str,
    function: &'static str,
    reason: &'static str,
}

/// Every production call that builds a signing key from raw seed bytes
/// outside Lillux.
const PINNED_SEED_CALLERS: &[SeedCaller] = &[
    SeedCaller {
        path: "crates/daemon/ryeos-api/src/handlers/remote_worker_workflows_plant.rs",
        function: "operation_for",
        reason: "a fixed-seed signing key for a test fixture; the module is declared under cfg(any(test, feature = \"test-support\")) in its parent",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-app/src/bundle_publication/test_publication.rs",
        function: "from_seed",
        reason: "a fixed-seed signing key for a test publisher; the module is declared under cfg(any(test, feature = \"test-support\")) in its parent",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-app/src/node_config/sections/external_execution.rs",
        function: "composed_test_fixture_with_settings_and_timeout",
        reason: "a fixed-seed signing key for a test fixture; the function is compiled only under cfg(test) or the test-support feature",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-app/src/node_config/sections/external_execution.rs",
        function: "test_fixture",
        reason: "a fixed-seed signing key for a test fixture; the function is compiled only under cfg(test) or the test-support feature",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-app/src/persistent_session_admission/factory_controls.rs",
        function: "populate_fixture",
        reason: "a fixed-seed signing key for a test fixture; the module is declared under cfg(all(test, linux)) in its parent",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-app/src/state_store/external_test_fixtures.rs",
        function: "external_fixture_launch_metadata",
        reason: "a fixed-seed signing key for a test fixture; the function is compiled only under cfg(test) or the test-support feature",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-app/src/vault/external_channel.rs",
        function: "test_fixture",
        reason: "a fixed-seed signing key for a test fixture; the function is compiled only under cfg(test) or the test-support feature",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-node/src/init.rs",
        function: "load_or_create_operator_key",
        reason: "the operator key is derived from an HKDF over fresh OS randomness and the contribution digest, so the seed is a derivation output and is never stored; the key is written through to_pkcs8_pem into the 0600 store",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-node/src/native_capacity/account/persistence_controls.rs",
        function: "operator_reissue_anchor_opens_only_with_its_present_verified_document",
        reason: "a fixed-seed signing key for a test fixture; the module is declared under cfg(all(test, linux)) in its parent",
    },
    SeedCaller {
        path: "crates/daemon/ryeos-node/src/native_capacity/account/persistence_controls.rs",
        function: "an_unsealed_reissuance_by_a_registry_key_is_refused_at_the_open",
        reason: "a fixed-seed signing key for a test fixture; the module is declared under cfg(all(test, linux)) in its parent",
    },
    SeedCaller {
        path: "crates/state/ryeos-state/src/signer.rs",
        function: "new",
        reason: "a fixed-seed signing key for a test fixture; the function is compiled only under cfg(test) or the test-support feature",
    },
];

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

/// Rule e over one Rust source's production text: (path, function) of every
/// seed-constructor call.
fn seed_calls(relative: &str, production: &str) -> Vec<(String, String)> {
    if relative.starts_with(LILLUX_DIR) || is_test_file(relative) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for name in ["::from_seed(", "signing_key_from_seed("] {
        for (offset, _) in production.match_indices(name) {
            if name == "signing_key_from_seed(" && production[..offset].trim_end().ends_with("fn") {
                continue;
            }
            found.push((relative.to_owned(), enclosing_function(production, offset)));
        }
    }
    found
}

fn scan_seed_callers(root: &Path) -> Vec<(String, String)> {
    let mut all = Vec::new();
    for sub in SCANNED_ROOTS {
        files(&root.join(sub), &mut all);
    }
    let mut found = Vec::new();
    for path in all {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.ends_with(".rs") {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path).expect("read source");
        if text.contains("from_seed(") {
            let production = rust_source_text::production_text(&relative, &text);
            found.extend(seed_calls(&relative, &production));
        }
    }
    found.sort();
    found
}

fn scan(root: &Path) -> Vec<String> {
    let mut all = Vec::new();
    for sub in SCANNED_ROOTS {
        files(&root.join(sub), &mut all);
    }
    let mut found = Vec::new();
    for path in all {
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "Cargo.toml" {
            let text = std::fs::read_to_string(&path).expect("read manifest");
            found.extend(manifest_names_library(&relative, &text));
        } else if name.ends_with(".rs") {
            let text = std::fs::read_to_string(&path).expect("read source");
            found.extend(library_named(&relative, &text));
            found.extend(removed_names_imported(&relative, &text));
            if TAG_PREFIX_CALLS
                .iter()
                .chain(LIBRARY_CONSTRUCTORS)
                .any(|needle| text.contains(needle))
            {
                let production = rust_source_text::production_text(&relative, &text);
                found.extend(hand_parses(&relative, &production));
            }
        }
    }
    found
}

#[test]
fn the_ed25519_library_stays_inside_lillux_and_no_tag_is_read_by_hand() {
    let found = scan(&repository_root());
    assert!(
        found.is_empty(),
        "the Ed25519 library's types or a hand-read algorithm tag outside Lillux; use \
         lillux::crypto::{{PublicKey, KeySignature, TaggedSignature}} (parse, \
         parse_ed25519, from_raw):\n  {}",
        found.join("\n  ")
    );
}

#[test]
fn a_planted_library_use_outside_lillux_is_refused() {
    let planted = "use ed25519_dalek::SigningKey;\n";
    assert_eq!(library_named("crates/x/src/lib.rs", planted).len(), 1);
    assert!(library_named("crates/kernel/lillux/src/crypto.rs", planted).is_empty());
    // A test file, a build script and an example are scanned like source.
    for relative in [
        "crates/x/tests/it.rs",
        "crates/x/build.rs",
        "crates/x/examples/e.rs",
        "crates/x/benches/b.rs",
    ] {
        assert_eq!(library_named(relative, planted).len(), 1, "{relative}");
    }
}

#[test]
fn a_planted_manifest_dependency_is_refused() {
    let planted = "[dev-dependencies]\ned25519-dalek = \"2\"\n";
    assert!(manifest_names_library("crates/x/Cargo.toml", planted).is_some());
    let renamed = "[dependencies]\ndalek = { package = \"ed25519-dalek\", version = \"2\" }\n";
    assert!(manifest_names_library("crates/x/Cargo.toml", renamed).is_some());
    assert!(manifest_names_library(LILLUX_MANIFEST, planted).is_none());
    assert!(manifest_names_library("crates/clients/terminal/Cargo.toml", planted).is_some());
}

#[test]
fn a_planted_import_of_a_removed_name_is_refused() {
    for planted in [
        "use lillux::crypto::SigningKey;\n",
        "use lillux::crypto::{KeySignature, VerifyingKey};\n",
        "use lillux::crypto::{Signer as _, PublicKey};\n",
        "use lillux::crypto::*;\n",
        "use lillux::crypto::DecodePrivateKey;\n",
        "let k: lillux::crypto::Signature = s;\n",
    ] {
        assert_eq!(
            removed_names_imported("crates/x/src/lib.rs", planted).len(),
            1,
            "{planted}"
        );
    }
    assert!(
        removed_names_imported(
            "crates/x/src/lib.rs",
            "use lillux::crypto::{Ed25519SigningKey, KeySignature, PublicKey};\n"
        )
        .is_empty()
    );
}

#[test]
fn a_planted_hand_parse_in_production_is_refused_and_in_a_test_is_not() {
    let tag = "fn f(s: &str) { let _ = s.strip_prefix(\"ed25519:\"); }\n";
    assert_eq!(hand_parses("crates/x/src/lib.rs", tag).len(), 1);
    let p256 = "fn f(s: &str) -> bool { s.starts_with(\"p256:\") }\n";
    assert_eq!(hand_parses("crates/x/src/lib.rs", p256).len(), 1);
    let trim = "fn f(s: &str) -> &str { s.trim_start_matches(\"ed25519:\") }\n";
    assert_eq!(hand_parses("crates/x/src/lib.rs", trim).len(), 1);
    for call in [
        "VerifyingKey::from_bytes(&b)",
        "SigningKey::from_bytes(&b)",
        "Signature::from_bytes(&b)",
        "Signature::from_slice(&b)",
    ] {
        let planted = format!("fn f() {{ let _ = {call}; }}\n");
        assert_eq!(
            hand_parses("crates/x/src/lib.rs", &planted).len(),
            1,
            "{call}"
        );
    }
    // Lillux's own types have the same method names and are not the library's.
    assert!(
        hand_parses(
            "crates/x/src/lib.rs",
            "fn f() { KeySignature::from_bytes(&b); }\n"
        )
        .is_empty()
    );
    assert!(hand_parses("crates/x/tests/it.rs", tag).is_empty());
    assert!(hand_parses("crates/x/src/tests.rs", tag).is_empty());
    assert!(hand_parses("crates/kernel/lillux/src/crypto/key.rs", tag).is_empty());
}

#[test]
fn every_production_seed_constructor_call_is_pinned_by_name_and_reason() {
    let found = scan_seed_callers(&repository_root());
    let mut pinned: Vec<(String, String)> = PINNED_SEED_CALLERS
        .iter()
        .map(|caller| {
            assert!(!caller.reason.is_empty(), "{} has no reason", caller.path);
            (caller.path.to_owned(), caller.function.to_owned())
        })
        .collect();
    pinned.sort();
    let unlisted: Vec<_> = found.iter().filter(|c| !pinned.contains(c)).collect();
    let stale: Vec<_> = pinned.iter().filter(|c| !found.contains(c)).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "seed-constructor calls changed.\n  unlisted (pin them with a reason, or build the key \
         from a Lillux-owned form): {unlisted:#?}\n  listed but gone: {stale:#?}"
    );
}

#[test]
fn a_planted_seed_constructor_call_is_found_and_a_definition_is_not() {
    let planted = "fn make() {\n    let k = Ed25519SigningKey::from_seed(&[1; 32]);\n}\n";
    assert_eq!(
        seed_calls("crates/x/src/lib.rs", planted),
        vec![("crates/x/src/lib.rs".to_owned(), "make".to_owned())]
    );
    let via_function = "fn make2() { signing_key_from_seed(&s); }\n";
    assert_eq!(seed_calls("crates/x/src/lib.rs", via_function).len(), 1);
    let definition = "pub fn signing_key_from_seed(seed: &[u8; 32]) {}\n";
    assert!(seed_calls("crates/x/src/lib.rs", definition).is_empty());
    assert!(seed_calls("crates/x/tests/it.rs", planted).is_empty());
    assert!(seed_calls("crates/kernel/lillux/src/crypto.rs", planted).is_empty());
}
