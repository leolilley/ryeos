use std::collections::BTreeMap;

use ryeos_node::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};
use ryeos_node_runtime::identity::NodeIdentity;

use super::*;

fn under<'a>(
    node: &'a NodeIdentity,
    request: &'a SignedRequest,
    digest: &'a str,
    expected: &'a str,
) -> Signing<'a> {
    Signing::UnderRequest(UnderRequest {
        node,
        request,
        request_digest: digest,
        signer_fingerprint: "a",
        signer_public_key: "k",
        grant_position: GrantPosition {
            seq: 1,
            envelope_hash: "e".repeat(64),
        },
        expected_bundle_set: expected,
    })
}

fn request(key: &lillux::crypto::Ed25519SigningKey) -> SignedRequest {
    SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: "a".repeat(64),
            signer_fingerprint: lillux::crypto::fingerprint(&key.public_key()),
            signer_grant_digest: Some("9".repeat(64)),
            signer_origin_site_id: None,
            operation: "node.bundle-set.update".to_owned(),
            arguments: serde_json::json!({}),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            not_after: "2026-12-24T01:00:00Z".to_owned(),
        },
        key,
    )
    .unwrap()
}

#[test]
fn the_built_set_is_compared_in_this_one_place_and_a_mismatch_is_a_typed_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let node = NodeIdentity::create(&dir.path().join("node.pem")).unwrap();
    let person = lillux::crypto::signing_key_from_seed(&[5; 32]);
    let signed = request(&person);
    let expected = "b".repeat(64);
    let digest = "d".repeat(64);
    let signing = under(&node, &signed, &digest, &expected);
    signing.check_set(&expected, "").unwrap();
    let error = signing.check_set(&"c".repeat(64), "").unwrap_err();
    let refusal = error.downcast_ref::<HandlerRefusal>().expect("typed");
    assert_eq!(refusal.code, BUNDLE_SET_UPDATE_SET_MISMATCH);
    // The stopped-node command's request signs no set, so nothing is compared.
    Signing::OwnProcess {
        key_path: dir.path(),
    }
    .check_set(&"c".repeat(64), "")
    .unwrap();
}

#[test]
fn only_the_request_being_prepared_stands_as_an_applied_update() {
    use consumer::AppliedUpdateLookup as _;
    let lookup = ThisRequest {
        request_digest: "d".repeat(64),
        signer_fingerprint: "s".repeat(64),
    };
    lookup.proves(&"d".repeat(64), &"s".repeat(64)).unwrap();
    assert!(lookup.proves(&"e".repeat(64), &"s".repeat(64)).is_err());
    assert!(lookup.proves(&"d".repeat(64), &"t".repeat(64)).is_err());
}
