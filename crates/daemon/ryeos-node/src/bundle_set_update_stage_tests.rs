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

#[cfg(unix)]
#[test]
fn a_present_but_unreadable_record_is_a_read_fault_and_a_link_is_an_unverified_record() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let key = node.signing_key().public_key();
    let digest = "a".repeat(64);
    write(&root, node.signing_key(), &stage(&digest)).unwrap();
    let path = record_path(&root, &digest).unwrap();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::File::open(&path).is_ok(); // a superuser reads through the mode
    let result = read(&root, &digest, &key);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    if !readable {
        assert!(matches!(result, Err(StageReadError::Io(_))), "{result:?}");
    }

    let other = "b".repeat(64);
    std::os::unix::fs::symlink(&path, record_path(&root, &other).unwrap()).unwrap();
    assert!(matches!(
        read(&root, &other, &key),
        Err(StageReadError::Unverified(_))
    ));
}

#[test]
fn the_records_are_the_roots_of_their_objects_and_the_number_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = identity(&root.join("k"), "node.pem");
    let key = node.signing_key().public_key();
    assert!(object_roots(&root, &key).unwrap().is_empty());
    let digest = "a".repeat(64);
    let mut record = stage(&digest);
    record.catalog_publication_attestation_hash = "1".repeat(64);
    record.set_attestation_hash = "2".repeat(64);
    write(&root, node.signing_key(), &record).unwrap();
    assert_eq!(
        object_roots(&root, &key).unwrap(),
        vec!["1".repeat(64), "2".repeat(64)]
    );
    remove(&root, &digest).unwrap();
    assert!(
        object_roots(&root, &key).unwrap().is_empty(),
        "a removed stage lets its objects be swept"
    );
    for index in 0..MAX_RECORDS {
        write(&root, node.signing_key(), &stage(&format!("{index:064x}"))).unwrap();
    }
    assert!(write(&root, node.signing_key(), &stage(&"f".repeat(64))).is_err());
    // A rerun for a request that already has a record still converges.
    write(&root, node.signing_key(), &stage(&format!("{:064x}", 0))).unwrap();
}

#[test]
fn read_errors_are_sorted_by_their_own_kind() {
    use std::io::{Error, ErrorKind};
    let io = |error: Error| anyhow::Error::new(error).context("read the record");
    // A fault of the environment is retried, never read as a bad record.
    for fault in [
        Error::from(ErrorKind::PermissionDenied),
        Error::from_raw_os_error(libc::EIO),
        Error::from(ErrorKind::Interrupted),
        Error::from_raw_os_error(libc::EACCES),
    ] {
        let label = format!("{fault:?}");
        assert!(
            matches!(sort_read_error(io(fault)), StageReadError::Io(_)),
            "{label}"
        );
    }
    // A link, a directory or an invalid file is a record that does not verify.
    for shape in [
        Error::from_raw_os_error(libc::ELOOP),
        Error::from_raw_os_error(libc::ENOTDIR),
        Error::from_raw_os_error(libc::EISDIR),
        Error::from(ErrorKind::InvalidData),
    ] {
        let label = format!("{shape:?}");
        assert!(
            matches!(sort_read_error(io(shape)), StageReadError::Unverified(_)),
            "{label}"
        );
    }
    // No operating-system error at all (not a regular file, over the size bound).
    assert!(matches!(
        sort_read_error(anyhow::anyhow!("secure file exceeds the bound")),
        StageReadError::Unverified(_)
    ));
}
