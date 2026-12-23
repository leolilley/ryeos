use std::collections::BTreeMap;

use super::*;
use crate::offline_operation::contract::{
    RECEIPT_SCHEMA, ReceiptBody, RequestBody, SignedReceipt, SignedRequest,
};

const GRANT: &str = "9999999999999999999999999999999999999999999999999999999999999999";

fn receipt(operation: &str, signer: &str, grant: Option<&str>, result: Value) -> SignedReceipt {
    let key = lillux::crypto::generate_signing_key();
    let request = SignedRequest::sign(
        RequestBody {
            schema: crate::offline_operation::contract::REQUEST_SCHEMA.to_owned(),
            node_fingerprint: "a".repeat(64),
            signer_fingerprint: signer.to_owned(),
            signer_grant_digest: grant.map(str::to_owned),
            signer_origin_site_id: None,
            operation: operation.to_owned(),
            arguments: json!({}),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            not_after: "2026-12-24T01:00:00Z".to_owned(),
        },
        &key,
    )
    .unwrap();
    SignedReceipt::sign(
        ReceiptBody {
            schema: RECEIPT_SCHEMA.to_owned(),
            sequence: 1,
            previous: "0".repeat(64),
            node_fingerprint: "a".repeat(64),
            request_digest: request.digest().unwrap(),
            request,
            measured_preconditions: BTreeMap::new(),
            result,
            discarded_grant_digests: Vec::new(),
            recorded_at: "2026-12-24T00:00:00Z".to_owned(),
        },
        &key,
    )
    .unwrap()
}

fn prepared() -> Value {
    prepared_result(&"d".repeat(64), &"e".repeat(64), &"f".repeat(64))
}

#[test]
fn a_prepared_update_by_the_named_signer_is_proved() {
    let proof = judge(
        Some(receipt(UPDATE_OPERATION, "signer", Some(GRANT), prepared())),
        "signer",
        Some(&"d".repeat(64)),
        |grant| grant == GRANT,
    )
    .unwrap();
    assert_eq!(proof.signer_fingerprint(), "signer");
    assert_eq!(proof.successor_completion_digest(), "d".repeat(64));
    assert_eq!(proof.expected_bundle_set(), "f".repeat(64));
}

#[test]
fn every_way_a_request_is_not_an_applied_update_is_refused_with_its_own_reason() {
    let ok = |op: &str, signer: &str, grant: Option<&str>, result: Value| {
        receipt(op, signer, grant, result)
    };
    let cases: Vec<(Option<SignedReceipt>, &str, Option<String>, Refusal)> = vec![
        (None, "signer", None, Refusal::NoReceipt),
        (
            Some(ok(
                "node.bundle.apply-staged",
                "signer",
                Some(GRANT),
                prepared(),
            )),
            "signer",
            None,
            Refusal::OtherOperation,
        ),
        (
            Some(ok(
                UPDATE_OPERATION,
                "someone-else",
                Some(GRANT),
                prepared(),
            )),
            "signer",
            None,
            Refusal::SignerDiffers,
        ),
        (
            Some(ok(
                UPDATE_OPERATION,
                "signer",
                Some(GRANT),
                json!({"outcome": "refused", "code": "bundle_set_update_unstaged"}),
            )),
            "signer",
            None,
            Refusal::NotPrepared,
        ),
        (
            Some(ok(UPDATE_OPERATION, "signer", Some(GRANT), prepared())),
            "signer",
            Some("0".repeat(64)),
            Refusal::SuccessorDiffers,
        ),
        (
            Some(ok(
                UPDATE_OPERATION,
                "signer",
                Some("1".repeat(64).as_str()),
                prepared(),
            )),
            "signer",
            None,
            Refusal::GrantNotInLog,
        ),
    ];
    for (found, signer, successor, expected) in cases {
        let got = judge(found, signer, successor.as_deref(), |grant| grant == GRANT).unwrap_err();
        assert_eq!(got, expected);
    }
}
