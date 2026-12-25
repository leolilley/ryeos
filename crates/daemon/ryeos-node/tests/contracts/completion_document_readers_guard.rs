// Every file that names the completion record, and what it does with it.
// A completion document can now carry `update_proof` beside `request`, and its
// authority can carry `proof_digest`. A reader either parses the document
// through the one typed reader (which refuses an unknown field and judges the
// proof) or treats the file as opaque bytes (a digest, an existence test or a
// copy), so none can misread a new field. This guard pins the list: a new file
// that names the record fails here until it is classified with how it handles
// the new fields.

use std::path::{Path, PathBuf};

use crate::rust_source_text;

const NAMES: &[&str] = &["init-completion.json", "init_completion_path("];

/// (file, how it reads the record)
const READERS: &[(&str, &str)] = &[
    // The one typed reader: `read_sealed_completion` refuses a document with
    // an unknown field, and `update_proof` is a field of the type.
    ("crates/daemon/ryeos-node/src/init.rs", "typed"),
    // The chain verifier reads each link through its own typed link, which
    // carries `update_proof` and refuses a proof field on a root or an
    // apply-staged link.
    (
        "crates/daemon/ryeos-node/src/init/completion_chain.rs",
        "typed chain",
    ),
    // The re-issue's successor: built from the head's own typed link and
    // written through the chain's staging, so it carries no field of its own.
    (
        "crates/daemon/ryeos-node/src/init/reissue_completion.rs",
        "typed chain",
    ),
    // A digest of the file's bytes for the precondition fact.
    (
        "crates/daemon/ryeos-node/src/offline_operation/facts.rs",
        "bytes",
    ),
    // The retained bytes, compared to the verifier's own completion digest.
    ("crates/daemon/ryeos-node/src/native_capacity.rs", "bytes"),
    // The path, the old and new bytes and their hashes for a transaction.
    (
        "crates/daemon/ryeos-app/src/bundle_set_transaction.rs",
        "bytes",
    ),
    // The path and the old bytes the apply names.
    ("crates/daemon/ryeos-node/src/bundle_set_apply.rs", "bytes"),
    // The old bytes the stopped-node update names.
    (
        "crates/daemon/ryeos-api/src/remote/bundle_set_update.rs",
        "bytes",
    ),
    // The head's hash, to see whether the successor already landed.
    (
        "crates/daemon/ryeos-node/src/offline_operation/bundle_set_update_op.rs",
        "bytes",
    ),
    // The head's digest, to tell whether an outcome record's restored
    // completion is still the head.
    (
        "crates/daemon/ryeos-node/src/bundle_set_update_outcome.rs",
        "bytes",
    ),
    // Existence only.
    (
        "crates/engine/ryeos-node-runtime/src/act_applier/mod.rs",
        "existence",
    ),
    // The test harness copies the bytes between restarts.
    (
        "crates/bin/daemon/src/test_support/respawn_retry.rs",
        "bytes",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read directory") {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if !matches!(name, "tests" | "target" | "benches" | "examples") {
                sources(&path, found);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !name.ends_with("tests.rs")
            && !name.ends_with("_tests.rs")
        {
            found.push(path);
        }
    }
}

#[test]
fn every_reader_of_the_completion_record_is_typed_or_reads_only_bytes() {
    let root = repo_root();
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    let mut found: Vec<String> = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).expect("read source");
        let production = rust_source_text::production_text(&relative, &source);
        if NAMES.iter().any(|name| production.contains(name)) {
            found.push(relative);
        }
    }
    found.sort();
    let mut expected: Vec<String> = READERS.iter().map(|(file, _)| (*file).to_owned()).collect();
    expected.sort();
    assert_eq!(
        found, expected,
        "a file that names the completion record appeared or went; classify it as typed, bytes or \
         existence, and say how it handles `update_proof` and `proof_digest`"
    );
}
