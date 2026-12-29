use super::*;
use ryeos_node_runtime::identity::NodeIdentity;

fn identity(root: &Path, name: &str) -> NodeIdentity {
    std::fs::create_dir_all(root).unwrap();
    NodeIdentity::create(&root.join(name)).unwrap()
}

fn prepared(digest: &str, completion: &[u8]) -> BundleSetUpdatePrepared {
    let hash = |c: char| c.to_string().repeat(64);
    BundleSetUpdatePrepared {
        schema: PREPARED_SCHEMA.to_owned(),
        request_digest: digest.to_owned(),
        signer_fingerprint: "fp:signer".into(),
        apply: StoppedBundleSetApplyRequest {
            transaction_id: hash('1'),
            selection_hash: hash('2'),
            expected_active_selection: None,
            old_completion_hash: hash('3'),
            old_completion_bytes: b"old".to_vec(),
            new_completion_hash: lillux::sha256_hex(completion),
            new_completion_bytes: completion.to_vec(),
            old_installed_set_digest: hash('4'),
            new_installed_set_digest: hash('5'),
            old_catalog_high_water: Default::default(),
            new_catalog_high_water: Default::default(),
            catalog_rollback: None,
            actions: Vec::new(),
        },
    }
}

#[test]
fn a_record_round_trips_with_a_stable_digest_and_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let digest = "a".repeat(64);
    let key = node.signing_key().public_key();
    assert!(read(&root, &digest, &key).unwrap().is_none());
    let record = prepared(&digest, b"successor");
    let written = write(&root, node.signing_key(), &record).unwrap();
    let back = read(&root, &digest, &key).unwrap().unwrap();
    assert_eq!(back.digest().unwrap(), written);
    assert_eq!(
        back.successor_completion_digest(),
        lillux::sha256_hex(b"successor")
    );
    remove(&root, &digest).unwrap();
    assert!(read(&root, &digest, &key).unwrap().is_none());
    remove(&root, &digest).unwrap();
}

#[test]
fn a_record_from_another_key_is_never_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let other = identity(&root.join("o"), "other.pem");
    let digest = "a".repeat(64);
    write(&root, other.signing_key(), &prepared(&digest, b"s")).unwrap();
    assert!(read(&root, &digest, &node.signing_key().public_key()).is_err());
}

#[test]
fn a_completion_that_does_not_match_its_digest_is_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let digest = "a".repeat(64);
    let mut record = prepared(&digest, b"s");
    record.apply.new_completion_bytes = b"other".to_vec();
    assert!(write(&root, node.signing_key(), &record).is_err());
}
