use super::*;
use serde_json::json;

fn producer() -> ProductProducerAdmission {
    ProductProducerAdmission {
        canonical_ref: "graph:test/producer".into(),
        effective_definition_digest: "a".repeat(64),
        exact_program_hash: "b".repeat(64),
        producer_project_snapshot_hash: "c".repeat(64),
        launch_authority_digest: "d".repeat(64),
        admitted_parameters_digest: "e".repeat(64),
    }
}

fn content(tree: &str) -> Value {
    snapshot_content_identity(&tree.repeat(64), &"9".repeat(64))
}

#[test]
fn product_build_key_commits_source_content_parameters_and_partition() {
    let producer = producer();
    let partition = "f".repeat(64);
    let replay = "0".repeat(64);
    let digest =
        |producer: &ProductProducerAdmission, content: &Value, partition: &str, replay: &str| {
            product_build_subject_digest(producer, content, partition, replay)
        };
    let original = digest(&producer, &content("1"), &partition, &replay).unwrap();
    assert_eq!(
        original,
        digest(&producer.clone(), &content("1"), &partition, &replay).unwrap()
    );
    // A different source tree is a different subject.
    assert_ne!(
        original,
        digest(&producer, &content("2"), &partition, &replay).unwrap()
    );
    // The same tree under another effective policy is a different subject: a
    // key that left the policy out would hand back an answer built under the
    // old one.
    let other_policy = snapshot_content_identity(&"1".repeat(64), &"8".repeat(64));
    assert_ne!(
        original,
        digest(&producer, &other_policy, &partition, &replay).unwrap()
    );
    // The producer's own generation hash is not in the subject: only what it
    // stands for is.
    let mut regenerated = producer.clone();
    regenerated.producer_project_snapshot_hash = "7".repeat(64);
    assert_eq!(
        original,
        digest(&regenerated, &content("1"), &partition, &replay).unwrap()
    );
    let mut changed = producer.clone();
    changed.admitted_parameters_digest = "2".repeat(64);
    assert_ne!(
        original,
        digest(&changed, &content("1"), &partition, &replay).unwrap()
    );
    assert_ne!(
        original,
        digest(&producer, &content("1"), &"3".repeat(64), &replay).unwrap()
    );
    let mut attempt = producer.clone();
    attempt.launch_authority_digest = "4".repeat(64);
    assert_eq!(
        original,
        digest(&attempt, &content("1"), &partition, &replay).unwrap()
    );
    assert_ne!(
        original,
        digest(&producer, &content("1"), &partition, &"5".repeat(64)).unwrap()
    );
    assert!(digest(&producer, &content("1"), "pending", &replay).is_err());
    assert!(digest(&producer, &content("1"), &partition, "pending").is_err());
}

#[test]
fn a_snapshot_that_cannot_be_read_is_a_typed_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().to_path_buf());
    let error = snapshot_content(&cas, &"a".repeat(64)).unwrap_err();
    let typed = error
        .downcast_ref::<ProductBuildSnapshotUnreadable>()
        .expect("typed error");
    assert_eq!(typed.snapshot_hash, "a".repeat(64));
    assert!(
        error
            .to_string()
            .contains("product_build_snapshot_unreadable")
    );
    let _ = json!({});
}
