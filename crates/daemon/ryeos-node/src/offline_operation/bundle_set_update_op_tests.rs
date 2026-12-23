use super::*;

fn exact() -> serde_json::Value {
    let digest = "a".repeat(64);
    json!({
        "catalog_remote": "release",
        "catalog_namespace": "ryeos",
        "selection": {
            "mode": "exact",
            "catalog_publication_attestation_hash": digest,
            "catalog_publication_hash": digest,
            "catalog_snapshot_hash": digest,
            "set_attestation_hash": digest,
            "set_hash": digest,
        },
        "expected_bundle_set": "b".repeat(64),
    })
}

fn parse(value: serde_json::Value) -> Result<BundleSetUpdateArguments> {
    let arguments: BundleSetUpdateArguments = serde_json::from_value(value)?;
    arguments.validate()?;
    Ok(arguments)
}

#[test]
fn an_exact_and_a_channel_coordinate_are_accepted() {
    let arguments = parse(exact()).unwrap();
    assert!(!arguments.allow_catalog_rollback);
    let mut channel = exact();
    channel["selection"] = json!({
        "mode": "channel",
        "set_name": "core",
        "channel": "stable",
        "expected_catalog_publication_attestation_hash": null,
    });
    parse(channel).unwrap();
}

#[test]
fn a_url_a_key_path_and_an_unknown_field_are_refused() {
    for remote in ["https://example.test/catalog", "a/b", "", "host:443"] {
        let mut value = exact();
        value["catalog_remote"] = json!(remote);
        assert!(parse(value).is_err(), "{remote}");
    }
    let mut value = exact();
    value["operator_signing_key"] = json!("key.pem");
    assert!(parse(value).is_err(), "no key path rides the request");
}

#[test]
fn a_malformed_digest_is_refused() {
    let mut value = exact();
    value["expected_bundle_set"] = json!("ABC");
    assert!(parse(value).is_err());
    let mut value = exact();
    value["selection"]["set_hash"] = json!("short");
    assert!(parse(value).is_err());
}

fn stage_for(arguments: &BundleSetUpdateArguments) -> BundleSetUpdateStage {
    BundleSetUpdateStage {
        schema: bundle_set_update_stage::STAGE_SCHEMA.to_owned(),
        request_digest: "a".repeat(64),
        catalog_remote: arguments.catalog_remote.clone(),
        catalog_namespace: arguments.catalog_namespace.clone(),
        catalog_publication_attestation_hash: "a".repeat(64),
        catalog_publication_hash: "a".repeat(64),
        catalog_snapshot_hash: "a".repeat(64),
        set_attestation_hash: "a".repeat(64),
        set_hash: "a".repeat(64),
        catalog_publication_sequence: 1,
        expected_bundle_set: arguments.expected_bundle_set.clone(),
        allow_catalog_rollback: arguments.allow_catalog_rollback,
        staged_at: "2026-12-24T00:00:00Z".into(),
    }
}

#[test]
fn a_request_with_no_stage_a_bad_stage_or_a_mismatched_stage_is_refused_with_its_code() {
    let arguments = parse(exact()).unwrap();
    let code = |found: Result<BundleSetUpdateStage, (&'static str, &'static str)>| match found {
        Ok(_) => "accepted".to_owned(),
        Err((code, _)) => code.to_owned(),
    };
    assert_eq!(
        code(check_stage(&arguments, Ok(None))),
        BUNDLE_SET_UPDATE_UNSTAGED
    );
    assert_eq!(
        code(check_stage(&arguments, Err(()))),
        BUNDLE_SET_UPDATE_STAGE_UNVERIFIED
    );
    let mut other = stage_for(&arguments);
    other.expected_bundle_set = "f".repeat(64);
    assert_eq!(
        code(check_stage(&arguments, Ok(Some(other)))),
        BUNDLE_SET_UPDATE_STAGE_MISMATCH
    );
    let mut other = stage_for(&arguments);
    other.allow_catalog_rollback = !arguments.allow_catalog_rollback;
    assert_eq!(
        code(check_stage(&arguments, Ok(Some(other)))),
        BUNDLE_SET_UPDATE_STAGE_MISMATCH
    );
}

#[test]
fn a_stage_that_resolved_another_set_than_the_request_selected_is_refused() {
    let arguments = parse(exact()).unwrap();
    let code = |found: Result<BundleSetUpdateStage, (&'static str, &'static str)>| match found {
        Ok(_) => "accepted".to_owned(),
        Err((code, _)) => code.to_owned(),
    };
    let mut other = stage_for(&arguments);
    other.set_hash = "9".repeat(64);
    assert_eq!(
        code(check_stage(&arguments, Ok(Some(other)))),
        BUNDLE_SET_UPDATE_STAGE_MISMATCH
    );
    // A channel that pinned a catalog head must resolve to it.
    let mut channel = exact();
    channel["selection"] = json!({
        "mode": "channel",
        "set_name": "core",
        "channel": "stable",
        "expected_catalog_publication_attestation_hash": "a".repeat(64),
    });
    let arguments = parse(channel).unwrap();
    let mut other = stage_for(&arguments);
    other.catalog_publication_attestation_hash = "9".repeat(64);
    assert_eq!(
        code(check_stage(&arguments, Ok(Some(other)))),
        BUNDLE_SET_UPDATE_STAGE_MISMATCH
    );
    let agreeing = stage_for(&arguments);
    assert_eq!(
        code(check_stage(&arguments, Ok(Some(agreeing)))),
        "accepted"
    );
}

#[test]
fn a_refused_request_leaves_no_record_behind() {
    use ryeos_node_runtime::identity::NodeIdentity;
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::create_dir_all(root.join("k")).unwrap();
    let node = NodeIdentity::create(&root.join("k/node.pem")).unwrap();
    let key = node.signing_key().public_key();
    let arguments = parse(exact()).unwrap();
    let digest = "a".repeat(64);
    let mut stage = stage_for(&arguments);
    stage.request_digest = digest.clone();
    bundle_set_update_stage::write(&root, node.signing_key(), &stage).unwrap();
    clean(&root, &digest).unwrap();
    assert!(
        bundle_set_update_stage::read(&root, &digest, &key)
            .unwrap()
            .is_none(),
        "the record went with the refused request"
    );
    // A record that does not verify is removed too.
    let other = NodeIdentity::create(&root.join("k/other.pem")).unwrap();
    bundle_set_update_stage::write(&root, other.signing_key(), &stage).unwrap();
    assert!(matches!(
        bundle_set_update_stage::read(&root, &digest, &key),
        Err(StageReadError::Unverified(_))
    ));
    clean(&root, &digest).unwrap();
    assert!(
        bundle_set_update_stage::read(&root, &digest, &key)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_request_with_no_grant_digest_is_a_typed_refusal_not_a_fault() {
    use super::super::contract::{REQUEST_SCHEMA, RequestBody};
    let body = RequestBody {
        schema: REQUEST_SCHEMA.to_owned(),
        node_fingerprint: "a".repeat(64),
        signer_fingerprint: "b".repeat(64),
        signer_grant_digest: None,
        signer_origin_site_id: None,
        operation: "node.bundle-set.update".to_owned(),
        arguments: json!({}),
        inputs: Default::default(),
        expected_result: Default::default(),
        precondition: Default::default(),
        issued_at: "2026-12-24T00:00:00Z".to_owned(),
        not_after: "2026-12-24T01:00:00Z".to_owned(),
    };
    let error = require_grant_digest(&body).unwrap_err();
    let refusal = error.downcast_ref::<HandlerRefusal>().expect("typed");
    assert_eq!(refusal.code, BUNDLE_SET_UPDATE_GRANT_DIGEST_MISSING);
}
