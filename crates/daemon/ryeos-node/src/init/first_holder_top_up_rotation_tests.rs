//! A first holder's old key, once the operator key is rotated, tops nothing up.

use super::tests::set_up_named_for_rotation;
use crate::key_rotation::{
    RotatedKey, RotationRequest, install_staged_key, prepare_rotation_stating, rotate,
};
use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};

#[test]
fn a_rotated_holders_old_key_is_refused_and_nothing_is_written() {
    let node = set_up_named_for_rotation();
    let old_key = node.holder_key.clone();
    let old_fp = node.holder.clone();
    let prepared = prepare_rotation_stating(
        &node.root,
        RotatedKey::Operator,
        Some(ryeos_engine::trust::KeyCustody::File),
    )
    .expect("prepare");
    let statement = String::from_utf8(prepared.statement.clone()).unwrap();
    let request = SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: node.node.fingerprint().to_owned(),
            signer_fingerprint: old_fp.clone(),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: "node.operator.rotate".to_owned(),
            arguments: serde_json::json!({}),
            inputs: Default::default(),
            expected_result: Default::default(),
            precondition: Default::default(),
            issued_at: lillux::time::iso8601_now(),
            not_after: lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 3600),
        },
        &old_key,
    )
    .unwrap();
    let request_digest = request.digest().unwrap();
    let lock = node.lock();
    rotate(
        RotatedKey::Operator,
        RotationRequest {
            app_root: &node.root,
            state_lock: &lock,
            node_key: node.node.signing_key(),
            request_digest: &request_digest,
            signer_fingerprint: &old_fp,
            signer: crate::apply_authority::DocumentSigner::Request {
                node: node.node.signing_key(),
                request: &request,
            },
            statement: &statement,
            genesis: prepared.genesis.as_deref(),
        },
    )
    .expect("rotate");
    install_staged_key(&node.root, RotatedKey::Operator).expect("the operator installs its key");
    let before = std::fs::read_dir(node.keys())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::BTreeSet<_>>();
    let error = super::run(
        &node.root,
        &lock,
        &node.node_key,
        &old_key,
        Some(&"1".repeat(64)),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("first_holder_key_unavailable"),
        "{error:#}"
    );
    let after = std::fs::read_dir(node.keys())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(before, after);
}
