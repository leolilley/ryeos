// `PublicKey::as_ed25519()` hands out the Ed25519 library key to code that has
// not moved onto the opaque key yet. Each production caller outside Lillux is
// listed here by file and enclosing function, so no new caller lands unseen
// and the hatch can be removed once the list is empty. A listed caller that no
// longer exists fails too: the list is kept exact.
//
// The production text of a file is the part before its top-level test module.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const HATCH: &str = ".as_ed25519(";

/// (repository-relative file, enclosing function) of every allowed caller.
const ALLOWED: &[(&str, &str)] = &[
    // Stored [u8; 32] evidence keys handed to callers typed VerifyingKey until
    // the return type moves onto PublicKey.
    (
        "crates/state/ryeos-state/src/external_content/products/qualification_testimony.rs",
        "attester_key",
    ),
    (
        "crates/state/ryeos-state/src/external_content/products/qualification_testimony.rs",
        "origin_node_key",
    ),
    (
        "crates/state/ryeos-state/src/external_content/products/transfer.rs",
        "origin_key",
    ),
    // Trust-store signers and the node key are stored typed VerifyingKey
    // until the trust store holds PublicKey.
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "decode_verifying_key",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/trust.rs",
        "from_signer_entries",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/trust/registry.rs",
        "verifying_key",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/trust/registry.rs",
        "load_node_verifying_key",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/trust/registry.rs",
        "new_verifying_key",
    ),
    // The node identity and authorized-key grants hand out VerifyingKey
    // until their records hold PublicKey.
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "verified_key",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "load_grant_ignoring_revocation",
    ),
    // Remote node keys decoded for pins and descriptors, still typed
    // VerifyingKey by their many callers.
    (
        "crates/daemon/ryeos-api/src/remote/config.rs",
        "decode_signing_key",
    ),
    (
        "crates/daemon/ryeos-api/src/remote/descriptor.rs",
        "decode_node_key",
    ),
    // ryeos-app keys handed to callees in other crates that still take
    // VerifyingKey (trusted signers, retained manifests, attestations).
    (
        "crates/daemon/ryeos-app/src/bundle_publication/standalone_publisher.rs",
        "new",
    ),
    (
        "crates/daemon/ryeos-app/src/bundle_publication/standalone_publisher.rs",
        "new_resolving",
    ),
    (
        "crates/daemon/ryeos-app/src/bundle_publication/standalone_publisher.rs",
        "verify_release_evidence",
    ),
    (
        "crates/daemon/ryeos-app/src/bundle_publication/standalone_publisher.rs",
        "verify_substrate_release_evidence",
    ),
    (
        "crates/daemon/ryeos-app/src/external_artifacts.rs",
        "publish_retained_lifecycle_artifacts",
    ),
    (
        "crates/daemon/ryeos-app/src/external_artifacts.rs",
        "verify_retained_lifecycle_closure",
    ),
    (
        "crates/daemon/ryeos-app/src/external_artifacts.rs",
        "verify_retained_lifecycle_declaration",
    ),
    (
        "crates/daemon/ryeos-app/src/node_config/sections/external_execution.rs",
        "validate",
    ),
    (
        "crates/daemon/ryeos-app/src/node_config/sections/runtime_snapshot_production/mod.rs",
        "validate",
    ),
    (
        "crates/daemon/ryeos-app/src/node_config/sections/runtime_snapshot_qualification/mod.rs",
        "validate",
    ),
    (
        "crates/daemon/ryeos-app/src/operator_external_content/remote_testimony_inspection.rs",
        "node_public_key",
    ),
    (
        "crates/daemon/ryeos-app/src/retained_bundle_evidence.rs",
        "retained_verifier",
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

#[test]
fn every_production_caller_of_the_ed25519_hatch_is_listed() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let lillux = root.join("crates/kernel/lillux");

    let mut found = BTreeSet::new();
    for path in files {
        if path.starts_with(&lillux) {
            continue;
        }
        let relative = path
            .strip_prefix(&root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains(HATCH) {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for (offset, _) in production.match_indices(HATCH) {
            found.insert((relative.clone(), enclosing_function(&production, offset)));
        }
    }

    let allowed: BTreeSet<(String, String)> = ALLOWED
        .iter()
        .map(|(file, function)| (file.to_string(), function.to_string()))
        .collect();
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "as_ed25519 callers changed.\n  new callers (move them onto PublicKey, \
         or list them with the reason): {unlisted:?}\n  listed callers no longer \
         present (remove them from ALLOWED): {stale:?}"
    );
}
