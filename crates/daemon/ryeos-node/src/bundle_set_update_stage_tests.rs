use super::*;
use crate::bundle_staging::StagingArea;
use ryeos_node_runtime::identity::NodeIdentity;

fn identity(root: &Path, name: &str) -> NodeIdentity {
    std::fs::create_dir_all(root).unwrap();
    NodeIdentity::create(&root.join(name)).unwrap()
}

fn stage(digest: &str) -> BundleSetUpdateStage {
    let hash = "c".repeat(64);
    BundleSetUpdateStage {
        schema: STAGE_SCHEMA.to_owned(),
        request_digest: digest.to_owned(),
        catalog_remote: "release".into(),
        catalog_namespace: "ryeos".into(),
        catalog_publication_attestation_hash: hash.clone(),
        catalog_publication_hash: hash.clone(),
        catalog_snapshot_hash: hash.clone(),
        set_attestation_hash: hash.clone(),
        set_hash: hash,
        catalog_publication_sequence: 7,
        expected_bundle_set: "e".repeat(64),
        allow_catalog_rollback: false,
        staged_at: "2026-12-24T00:00:00Z".into(),
    }
}

#[test]
fn a_record_round_trips_and_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let digest = "a".repeat(64);
    assert_eq!(
        read(&root, &digest, &node.signing_key().public_key()).unwrap(),
        None
    );
    write(&root, node.signing_key(), &stage(&digest)).unwrap();
    assert_eq!(
        read(&root, &digest, &node.signing_key().public_key()).unwrap(),
        Some(stage(&digest))
    );
    remove(&root, &digest).unwrap();
    assert_eq!(
        read(&root, &digest, &node.signing_key().public_key()).unwrap(),
        None
    );
    remove(&root, &digest).unwrap();
}

#[test]
fn a_record_from_another_key_or_for_another_request_is_never_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let other = identity(&root.join("o"), "other.pem");
    let digest = "a".repeat(64);
    write(&root, other.signing_key(), &stage(&digest)).unwrap();
    assert!(matches!(
        read(&root, &digest, &node.signing_key().public_key()),
        Err(StageReadError::Unverified(_))
    ));

    // A record copied under another request's name is refused.
    write(&root, node.signing_key(), &stage(&digest)).unwrap();
    let wrong = "b".repeat(64);
    std::fs::copy(
        record_path(&root, &digest).unwrap(),
        record_path(&root, &wrong).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        read(&root, &wrong, &node.signing_key().public_key()),
        Err(StageReadError::Unverified(_))
    ));
    assert!(matches!(
        read(&root, "not-a-digest", &node.signing_key().public_key()),
        Err(StageReadError::Unverified(_))
    ));
}

#[test]
fn the_record_is_its_own_kind_outside_the_bundle_staging_store() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let digest = "a".repeat(64);
    write(&root, node.signing_key(), &stage(&digest)).unwrap();
    assert_ne!(stage_root_for(&root), StagingArea::root_for(&root));
    assert_eq!(
        stage_root_for(&root).parent(),
        StagingArea::root_for(&root).parent(),
        "a sibling directory, not inside the staging area"
    );
    // The staging area neither sees nor needs the record: it is not created
    // by it, and it lists no stage.
    assert!(StagingArea::open_if_present(&root).unwrap().is_none());
    let area = StagingArea::open(&root).unwrap();
    assert!(
        area.list(&node.signing_key().public_key())
            .unwrap()
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_directory_is_a_read_fault_and_not_an_unverified_record() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let digest = "a".repeat(64);
    write(&root, node.signing_key(), &stage(&digest)).unwrap();
    let stage_dir = stage_root_for(&root);
    std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A superuser reads through the mode, so only check where it holds.
    let blocked = std::fs::read_dir(&stage_dir).is_err();
    let result = read(&root, &digest, &node.signing_key().public_key());
    std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    if blocked {
        assert!(matches!(result, Err(StageReadError::Io(_))), "{result:?}");
    }
}
