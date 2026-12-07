// A store rebuilt from a scoped signer list (`TrustStore::from_signer_entries`)
// has no registry records and no principal records: it judges a limited
// signer only by the `retired` value its entry carries. The one builder that
// works that value out from the node's full store, for registry retirement
// and for a principal record's retire or revoke alike, is
// `TrustStore::launch_signer_entries` (over `runtime_signer_entries`). A list
// flattened any other way (`TrustStore::signer_entries`, which carries no
// retirement at all, or a hand-rolled wrapper) would let a key its principal
// retired or revoked stand behind anything in a launched runtime or a daemon
// config read.
//
// So every production site that turns a signer list into a store is listed
// here by file and enclosing function, with where its list comes from:
//
// - `FEED_SITES`: calls of `from_signer_entries` and of the `VerifiedLoader`
//   constructors (which hand their list to `from_signer_entries`);
// - `PRODUCER_SITES`: calls of the principal-aware builders, the only places
//   the feed sites' lists are built from the node store;
// - `FLAT_SITES`: calls of `signer_entries()`, none of which feeds a store.
//
// A function that both feeds a store and calls a flattening builder
// (`signer_entries()` or a `trusted_signer_entries` wrapper) is reported
// whether or not it is listed, and any production call of a
// `trusted_signer_entries` wrapper is reported. Test modules, `tests`
// directories and test support files are not scanned.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// Calls that turn a signer list into a trust store.
const FEED_NAMES: &[&str] = &[
    "from_signer_entries",
    "VerifiedLoader::new",
    "VerifiedLoader::new_with_node_config",
    "VerifiedLoader::new_projectless_with_node_config",
];

/// The principal-aware builders.
const PRODUCER_NAMES: &[&str] = &["launch_signer_entries", "runtime_signer_entries"];

/// Builders that flatten the store into a list without its standing.
const FLAT_NAMES: &[&str] = &["signer_entries", "trusted_signer_entries"];

/// (file, enclosing function) of every production feed site.
const FEED_SITES: &[(&str, &str)] = &[
    // The one store a loader builds; its list is the constructor's argument.
    (
        "crates/engine/ryeos-runtime/src/verified_loader.rs",
        "build_trust",
    ),
    // Offline re-sign: the registry roots' own publisher bindings
    // (`PUBLISHER_TRUST.toml`), no node registry and no principal records.
    (
        "crates/bin/cli/src/lifecycle_bundle_resign.rs",
        "registry_trust",
    ),
    // Method runtime configs: the list from `method_runtime_config_snapshot_off_thread`.
    (
        "crates/engine/ryeos-executor/src/dispatch.rs",
        "verified_loader_for_method_runtime_under_authority",
    ),
    // Execution limits and controls: the list from `run_claimed_thread_row_inner`.
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "build_verified_loader_for_thread",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "build_verified_loader_for_thread_under_project_authority",
    ),
    // Release recipes and policies: builds its own list in place.
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_release.rs",
        "release_source_config_loader",
    ),
];

/// (file, enclosing function) of every production principal-aware build.
const PRODUCER_SITES: &[(&str, &str)] = &[
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "launch_signer_entries",
    ),
    (
        "crates/engine/ryeos-executor/src/augmentations/compose_context_positions.rs",
        "load_runtime_config_snapshot_cached",
    ),
    (
        "crates/engine/ryeos-executor/src/augmentations/compose_context_positions.rs",
        "runtime_config_snapshot_is_valid",
    ),
    (
        "crates/engine/ryeos-executor/src/dispatch.rs",
        "method_runtime_config_snapshot_off_thread",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/launch.rs",
        "run_claimed_thread_row_inner",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_release.rs",
        "release_source_config_loader",
    ),
];

/// (file, enclosing function) of every production `signer_entries()` call.
const FLAT_SITES: &[(&str, &str)] = &[
    // The principal-aware builder starts from the flat list and adds standing.
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "runtime_signer_entries",
    ),
    // The store's identity digest: the full list, never a store.
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "fingerprint",
    ),
    // A pin names a key the registry holds; compared by fingerprint only.
    (
        "crates/bin/cli/src/client_handlers.rs",
        "thread_verify_attestation",
    ),
];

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

/// The enclosing function of every call of `name` (a whole word followed by
/// `(`, not its definition) in `production`.
fn calls_of(production: &str, name: &str) -> Vec<String> {
    let text = without_line_comments(production);
    let bytes = text.as_bytes();
    let mut calls = Vec::new();
    for (offset, _) in text.match_indices(name) {
        let end = offset + name.len();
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
        calls.push(enclosing_function(&text, offset));
    }
    calls
}

/// Every (file, function) in the production text of the repository that
/// calls one of `names`.
fn sites_of(root: &Path, names: &[&str]) -> BTreeSet<(String, String)> {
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
        if !names.iter().any(|name| source.contains(name)) {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for (file, function) in sites_in(&relative, &production, names) {
            found.insert((file, function));
        }
    }
    found
}

fn sites_in(relative: &str, production: &str, names: &[&str]) -> BTreeSet<(String, String)> {
    names
        .iter()
        .flat_map(|name| calls_of(production, name))
        .filter(|function| !is_test_code(relative, function))
        .map(|function| (relative.to_string(), function))
        .collect()
}

/// The feed sites in `sites` that also flatten, and every
/// `trusted_signer_entries` caller: what the guard reports whatever is listed.
fn flattened_feeds(
    feeds: &BTreeSet<(String, String)>,
    flats: &BTreeSet<(String, String)>,
    wrappers: &BTreeSet<(String, String)>,
) -> BTreeSet<(String, String)> {
    feeds
        .intersection(flats)
        .cloned()
        .chain(wrappers.iter().cloned())
        .collect()
}

fn listed(list: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    list.iter()
        .map(|(file, function)| (file.to_string(), function.to_string()))
        .collect()
}

fn assert_exact(found: &BTreeSet<(String, String)>, list: &[(&str, &str)], what: &str) {
    let allowed = listed(list);
    assert_eq!(allowed.len(), list.len(), "a {what} site is listed twice");
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "production {what} sites changed.\n  new sites (a store built from a signer list \
         judges limited keys only by what the list carries; build it with \
         launch_signer_entries and list the site): {unlisted:#?}\n  listed sites no longer \
         present (remove them): {stale:#?}"
    );
}

#[test]
fn every_production_feed_site_is_listed() {
    assert_exact(
        &sites_of(&repository_root(), FEED_NAMES),
        FEED_SITES,
        "feed",
    );
}

#[test]
fn every_production_principal_aware_build_is_listed() {
    assert_exact(
        &sites_of(&repository_root(), PRODUCER_NAMES),
        PRODUCER_SITES,
        "principal-aware build",
    );
}

#[test]
fn every_production_flat_list_is_listed() {
    assert_exact(
        &sites_of(&repository_root(), &["signer_entries"]),
        FLAT_SITES,
        "flat signer list",
    );
}

#[test]
fn no_production_feed_site_takes_a_flattened_list() {
    let root = repository_root();
    let feeds = sites_of(&root, FEED_NAMES);
    let flats = sites_of(&root, FLAT_NAMES);
    let wrappers = sites_of(&root, &["trusted_signer_entries"]);
    let reported = flattened_feeds(&feeds, &flats, &wrappers);
    assert!(
        reported.is_empty(),
        "a store is built from a flattened signer list (no principal standing): {reported:#?}"
    );
}

#[test]
fn a_planted_feed_from_a_flattened_list_is_reported() {
    let planted = "\
pub fn load_release_policy(store: &TrustStore) -> Result<TrustStore, TrustError> {\n    let entries = trusted_signer_entries(store);\n    TrustStore::from_signer_entries(&entries)\n}\n\
fn build_trust(store: &TrustStore, root: PathBuf) -> anyhow::Result<VerifiedLoader> {\n    let entries = store.signer_entries();\n    ryeos_runtime::verified_loader::VerifiedLoader::new(\n        root,\n        vec![],\n        &entries,\n    )\n}\n";
    let label = "crates/planted/src/lib.rs";
    let production = rust_source_text::production_text(label, planted);
    let feeds = sites_in(label, &production, FEED_NAMES);
    let flats = sites_in(label, &production, FLAT_NAMES);
    let wrappers = sites_in(label, &production, &["trusted_signer_entries"]);
    let reported = flattened_feeds(&feeds, &flats, &wrappers);
    let site = |function: &str| (label.to_string(), function.to_string());
    assert_eq!(
        reported,
        [site("load_release_policy"), site("build_trust")].into()
    );
    // Neither is a listed feed site either, so the listing guard reports both.
    assert!(feeds.is_disjoint(&listed(FEED_SITES)));
    assert_eq!(feeds.len(), 2);
}

#[test]
fn principal_aware_feeds_comments_and_definitions_are_not_reported() {
    let source = "\
/// Built with `TrustStore::from_signer_entries(&store.signer_entries())` never.\n\
pub fn from_signer_entries(entries: &[TrustedSignerEntry]) -> Result<Self, TrustError> {\n    todo!()\n}\n\
fn release_source_config_loader(node_trust: &TrustStore, root: PathBuf) -> anyhow::Result<VerifiedLoader> {\n    // store.signer_entries() in a comment\n    let entries = node_trust.launch_signer_entries(node_trust, &NO_PROJECT);\n    VerifiedLoader::new_with_node_config(root, None, vec![], &entries)\n}\n\
fn rebuilt(store: &TrustStore) -> TrustStore {\n    TrustStore::from_signer_entries(&store.runtime_signer_entries()).unwrap()\n}\n\
#[cfg(test)]\nmod tests {\n    fn in_test(store: &TrustStore) {\n        TrustStore::from_signer_entries(&store.signer_entries()).unwrap();\n    }\n}\n";
    let label = "crates/planted/src/lib.rs";
    let production = rust_source_text::production_text(label, source);
    let feeds = sites_in(label, &production, FEED_NAMES);
    let flats = sites_in(label, &production, FLAT_NAMES);
    let wrappers = sites_in(label, &production, &["trusted_signer_entries"]);
    let site = |function: &str| (label.to_string(), function.to_string());
    assert_eq!(
        feeds,
        [site("release_source_config_loader"), site("rebuilt")].into()
    );
    assert!(flats.is_empty(), "{flats:#?}");
    assert!(flattened_feeds(&feeds, &flats, &wrappers).is_empty());
}
