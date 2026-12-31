use super::observed_manifest_entry;
use ryeos_state::objects::{
    EXTERNAL_CONTENT_MANIFEST_KIND, EXTERNAL_CONTENT_TREE_SCHEMA, ExternalContentManifestEntryKind,
};
use serde_json::{Value, json};

fn manifest(entries: Vec<Value>, total: u64) -> Value {
    json!({
        "schema": EXTERNAL_CONTENT_TREE_SCHEMA,
        "kind": EXTERNAL_CONTENT_MANIFEST_KIND,
        "entry_count": entries.len(),
        "total_bytes": total,
        "entries": entries,
    })
}

#[test]
fn a_file_path_reads_its_member_digest_from_the_manifest_and_a_directory_has_none() {
    let hex = lillux::Sha256Digest::of(b"claude").to_string();
    let hex = hex.strip_prefix("sha256:").unwrap().to_owned();
    let object = manifest(
        vec![
            json!({"path": "bin", "kind": "dir"}),
            json!({"path": "bin/claude", "kind": "file", "mode": 493, "blob_hash": hex, "size": 6}),
        ],
        6,
    );
    let (kind, digest) = observed_manifest_entry(&object, "bin/claude", "dep", "run", "r")
        .unwrap()
        .unwrap();
    assert_eq!(kind, ExternalContentManifestEntryKind::File);
    assert_eq!(digest.as_deref(), Some(hex.as_str()));
    let (kind, digest) = observed_manifest_entry(&object, "bin", "dep", "run", "r")
        .unwrap()
        .unwrap();
    assert_eq!(kind, ExternalContentManifestEntryKind::Dir);
    assert_eq!(digest, None);
    assert!(
        observed_manifest_entry(&object, "absent", "dep", "run", "r")
            .unwrap()
            .is_none()
    );
}
