use super::*;
use crate::node_name::validate_node_name;

const NOW: &str = "2026-12-25T00:00:00Z";

fn identity(dir: &std::path::Path) -> NodeIdentity {
    NodeIdentity::create(&dir.join("node-key.pem")).unwrap()
}

fn written(
    identity: &NodeIdentity,
    dir: &std::path::Path,
    name: Option<&str>,
) -> serde_json::Value {
    let path = dir.join("public-identity.json");
    identity
        .write_named_public_identity_at(&path, NOW, name)
        .unwrap();
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn names_follow_the_format_rule() {
    for ok in ["a", "node-1", "a1-b2-c3", &"a".repeat(32)] {
        validate_node_name(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in [
        "",
        "1node",
        "-node",
        "Node",
        "no de",
        "node_1",
        "nöde",
        &"a".repeat(33),
    ] {
        assert!(validate_node_name(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_named_document_verifies_and_carries_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let doc = written(&identity, dir.path(), Some("kitchen"));
    assert_eq!(doc["node_name"], "kitchen");
    let parsed: PublicIdentityDoc = serde_json::from_value(doc).unwrap();
    assert_eq!(parsed.node_name.as_deref(), Some("kitchen"));
    assert_eq!(
        parsed.verified_fingerprint().unwrap(),
        identity.fingerprint()
    );
}

#[test]
fn a_document_without_a_name_verifies_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let doc = written(&identity, dir.path(), None);
    assert!(doc.get("node_name").is_none(), "no name key is written");
    let parsed: PublicIdentityDoc = serde_json::from_value(doc).unwrap();
    assert_eq!(parsed.node_name, None);
    parsed.verified_fingerprint().unwrap();
}

#[test]
fn a_name_cannot_be_stripped_changed_or_added() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());

    let mut stripped = written(&identity, dir.path(), Some("kitchen"));
    stripped.as_object_mut().unwrap().remove("node_name");
    let stripped: PublicIdentityDoc = serde_json::from_value(stripped).unwrap();
    assert!(stripped.verified_fingerprint().is_err(), "stripped name");

    let mut changed = written(&identity, dir.path(), Some("kitchen"));
    changed["node_name"] = "garage".into();
    let changed: PublicIdentityDoc = serde_json::from_value(changed).unwrap();
    assert!(changed.verified_fingerprint().is_err(), "changed name");

    let mut added = written(&identity, dir.path(), None);
    added["node_name"] = "kitchen".into();
    let added: PublicIdentityDoc = serde_json::from_value(added).unwrap();
    assert!(added.verified_fingerprint().is_err(), "added name");
}

#[test]
fn a_null_or_malformed_name_is_refused_when_read() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    for bad in [
        serde_json::Value::Null,
        "".into(),
        "Kitchen".into(),
        "1st".into(),
    ] {
        let mut doc = written(&identity, dir.path(), None);
        doc["node_name"] = bad.clone();
        assert!(
            serde_json::from_value::<PublicIdentityDoc>(doc).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn an_invalid_name_is_refused_before_anything_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let path = dir.path().join("public-identity.json");
    assert!(
        identity
            .write_named_public_identity_at(&path, NOW, Some("Not Valid"))
            .is_err()
    );
    assert!(!path.exists());
}

#[test]
fn signing_the_identity_again_keeps_the_name_it_carries() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let path = dir.path().join("public-identity.json");
    identity
        .write_named_public_identity_at(&path, NOW, Some("kitchen"))
        .unwrap();
    identity.write_public_identity_keeping_name(&path).unwrap();
    let doc = NodeIdentity::load_public_identity(&path).unwrap();
    assert_eq!(doc.node_name.as_deref(), Some("kitchen"));
    doc.verified_fingerprint().unwrap();
}

#[test]
fn signing_the_identity_again_leaves_a_document_that_already_verifies_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let path = dir.path().join("public-identity.json");
    identity
        .write_named_public_identity_at(&path, NOW, Some("kitchen"))
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    identity.write_public_identity_keeping_name(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn signing_the_identity_again_replaces_a_document_of_another_key_keeping_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let other_dir = tempfile::tempdir().unwrap();
    let other = identity(other_dir.path());
    let identity = identity(dir.path());
    let path = dir.path().join("public-identity.json");
    other
        .write_named_public_identity_at(&path, NOW, Some("kitchen"))
        .unwrap();
    identity.write_public_identity_keeping_name(&path).unwrap();
    let doc = NodeIdentity::load_public_identity(&path).unwrap();
    assert_eq!(doc.verified_fingerprint().unwrap(), identity.fingerprint());
    assert_eq!(doc.node_name.as_deref(), Some("kitchen"));
}

#[test]
fn a_rename_keeps_created_at_and_reports_the_previous_name() {
    let dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let path = dir.path().join("public-identity.json");
    identity
        .write_named_public_identity_at(&path, NOW, None)
        .unwrap();
    assert_eq!(
        identity
            .write_renamed_public_identity(&path, "kitchen")
            .unwrap(),
        None
    );
    assert_eq!(
        identity
            .write_renamed_public_identity(&path, "garage")
            .unwrap(),
        Some("kitchen".to_owned())
    );
    let doc = NodeIdentity::load_public_identity(&path).unwrap();
    assert_eq!(doc.created_at, NOW);
    assert_eq!(doc.node_name.as_deref(), Some("garage"));
    doc.verified_fingerprint().unwrap();
    assert!(
        identity
            .write_renamed_public_identity(&path, "Bad Name")
            .is_err()
    );
    assert_eq!(
        NodeIdentity::load_public_identity(&path)
            .unwrap()
            .node_name
            .as_deref(),
        Some("garage")
    );
}

#[test]
fn a_rename_refuses_another_nodes_document() {
    let dir = tempfile::tempdir().unwrap();
    let other_dir = tempfile::tempdir().unwrap();
    let identity = identity(dir.path());
    let other = NodeIdentity::create(&other_dir.path().join("node-key.pem")).unwrap();
    let path = dir.path().join("public-identity.json");
    other
        .write_named_public_identity_at(&path, NOW, None)
        .unwrap();
    assert!(
        identity
            .write_renamed_public_identity(&path, "kitchen")
            .is_err()
    );
}
