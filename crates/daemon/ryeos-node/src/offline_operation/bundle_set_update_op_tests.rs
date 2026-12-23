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
    let hash = "c".repeat(64);
    BundleSetUpdateStage {
        schema: bundle_set_update_stage::STAGE_SCHEMA.to_owned(),
        request_digest: "a".repeat(64),
        signer_fingerprint: "d".repeat(64),
        catalog_remote: arguments.catalog_remote.clone(),
        catalog_namespace: arguments.catalog_namespace.clone(),
        catalog_publication_attestation_hash: hash.clone(),
        catalog_publication_hash: hash.clone(),
        catalog_snapshot_hash: hash.clone(),
        set_attestation_hash: hash.clone(),
        set_hash: hash,
        catalog_publication_sequence: 1,
        expected_bundle_set: arguments.expected_bundle_set.clone(),
        allow_catalog_rollback: arguments.allow_catalog_rollback,
        staged_at: "2026-12-24T00:00:00Z".into(),
    }
}

#[test]
fn a_request_with_no_stage_a_bad_stage_or_a_mismatched_stage_is_refused_with_its_code() {
    let arguments = parse(exact()).unwrap();
    let code = |value: Value| value["code"].as_str().unwrap().to_owned();
    assert_eq!(
        code(decide(&arguments, Ok(None))),
        BUNDLE_SET_UPDATE_UNSTAGED
    );
    assert_eq!(
        code(decide(&arguments, Err(()))),
        BUNDLE_SET_UPDATE_STAGE_UNVERIFIED
    );
    let mut other = stage_for(&arguments);
    other.expected_bundle_set = "f".repeat(64);
    assert_eq!(
        code(decide(&arguments, Ok(Some(other)))),
        BUNDLE_SET_UPDATE_STAGE_MISMATCH
    );
    let mut other = stage_for(&arguments);
    other.allow_catalog_rollback = !arguments.allow_catalog_rollback;
    assert_eq!(
        code(decide(&arguments, Ok(Some(other)))),
        BUNDLE_SET_UPDATE_STAGE_MISMATCH
    );
}
