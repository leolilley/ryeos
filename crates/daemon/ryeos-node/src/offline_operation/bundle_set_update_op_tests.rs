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
