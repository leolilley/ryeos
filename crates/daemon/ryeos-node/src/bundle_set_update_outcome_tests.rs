use ryeos_node_runtime::identity::NodeIdentity;

use super::*;

fn record(request: &str, prepared: &str) -> BundleSetUpdateOutcome {
    BundleSetUpdateOutcome {
        schema: OUTCOME_SCHEMA.to_owned(),
        request_digest: request.to_owned(),
        outcome: "abandoned".to_owned(),
        reason: "prepared_sources_missing".to_owned(),
        prepared_digest: prepared.to_owned(),
        successor_completion_digest: "s".repeat(64).replace('s', "5"),
        restored_completion_digest: Some("6".repeat(64)),
        live_bundle_set_digest: "7".repeat(64),
        missing: vec!["prepared/core.tree".to_owned()],
        missing_truncated: false,
    }
}

fn node(root: &Path) -> NodeIdentity {
    std::fs::create_dir_all(root.join("k")).unwrap();
    NodeIdentity::create(&root.join("k/node.pem")).unwrap()
}

#[test]
fn a_written_record_reads_back_with_its_result_and_another_nodes_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = node(&root);
    let key = node.signing_key().public_key();
    let digest = "1".repeat(64);
    let written = record(&digest, &"2".repeat(64));
    write(&root, node.signing_key(), &written).unwrap();
    let read = read(&root, &digest, &key).unwrap().unwrap();
    assert_eq!(read, written);
    assert_eq!(read.result()["outcome"], "abandoned");
    assert_eq!(read.result()["reason"], "prepared_sources_missing");
    let other = NodeIdentity::create(&root.join("k/other.pem")).unwrap();
    assert!(super::read(&root, &digest, &other.signing_key().public_key()).is_err());
    assert!(super::read(&root, &"9".repeat(64), &key).unwrap().is_none());
}

#[test]
fn a_tampered_record_is_listed_unverifiable_with_nothing_from_its_contents() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = node(&root);
    let key = node.signing_key().public_key();
    let digest = "1".repeat(64);
    write(&root, node.signing_key(), &record(&digest, &"2".repeat(64))).unwrap();
    let path = path_of(&root, &digest).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes
        .windows(8)
        .position(|window| window == b"missing\"")
        .unwrap();
    bytes[at] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let listed = list(&root, &key).unwrap();
    assert_eq!(listed.len(), 1);
    match &listed[0] {
        Listed::Unverifiable { file, why } => {
            assert_eq!(file, &format!("{digest}.abandoned"));
            assert!(!why.contains("prepared_sources_missing"), "{why}");
            assert!(!why.contains("prepared/core.tree"), "{why}");
        }
        Listed::Verified(_) => panic!("a changed record must not verify"),
    }
}

#[test]
fn a_later_apply_removes_every_record_readable_or_not() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = node(&root);
    write(
        &root,
        node.signing_key(),
        &record(&"1".repeat(64), &"2".repeat(64)),
    )
    .unwrap();
    write(
        &root,
        node.signing_key(),
        &record(&"3".repeat(64), &"2".repeat(64)),
    )
    .unwrap();
    std::fs::write(path_of(&root, &"3".repeat(64)).unwrap(), b"garbage").unwrap();
    assert_eq!(
        list(&root, &node.signing_key().public_key()).unwrap().len(),
        2
    );
    remove_all(&root).unwrap();
    assert!(
        list(&root, &node.signing_key().public_key())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_record_with_an_unknown_reason_or_outcome_is_refused() {
    let digest = "1".repeat(64);
    let mut bad = record(&digest, &"2".repeat(64));
    bad.reason = "somebody wrote this".to_owned();
    assert!(bad.validate().is_err());
    let mut bad = record(&digest, &"2".repeat(64));
    bad.outcome = "applied".to_owned();
    assert!(bad.validate().is_err());
}

#[test]
fn doctor_shows_a_record_only_while_its_restored_completion_is_the_head() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = node(&root);
    let key = node.signing_key().public_key();
    let digest = "1".repeat(64);
    write(&root, node.signing_key(), &record(&digest, &"2".repeat(64))).unwrap();
    let head = "6".repeat(64);
    let shown = doctor_findings(&root, Some(&head), &key).unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["kind"], "bundle_set_update_abandoned");
    assert_eq!(shown[0]["request_digest"], digest);
    // A later update moved the head: the stale record is ignored.
    assert!(
        doctor_findings(&root, Some(&"8".repeat(64)), &key)
            .unwrap()
            .is_empty()
    );
    assert!(doctor_findings(&root, None, &key).unwrap().is_empty());
}

#[test]
fn doctor_names_only_the_file_and_stage_of_a_record_that_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let node = node(&root);
    let key = node.signing_key().public_key();
    let digest = "1".repeat(64);
    write(&root, node.signing_key(), &record(&digest, &"2".repeat(64))).unwrap();
    std::fs::write(path_of(&root, &digest).unwrap(), b"not a signed record").unwrap();
    let shown = doctor_findings(&root, Some(&"6".repeat(64)), &key).unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["kind"], "bundle_set_update_outcome_unverifiable");
    assert_eq!(shown[0]["file"], format!("{digest}.abandoned"));
    assert!(shown[0].get("request_digest").is_none());
}
