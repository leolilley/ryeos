use std::collections::BTreeMap;

use lillux::crypto::{Ed25519SigningKey, signing_key_from_seed};

use super::*;
use crate::offline_operation::contract::{
    RECEIPT_SCHEMA, REQUEST_SCHEMA, ReceiptBody, RequestBody, SignedReceipt, SignedRequest,
};

const GRANT: &str = "9999999999999999999999999999999999999999999999999999999999999999";

fn person() -> Ed25519SigningKey {
    signing_key_from_seed(&[5; 32])
}

fn fingerprint_of(key: &Ed25519SigningKey) -> String {
    lillux::crypto::fingerprint(&key.public_key())
}

/// What a receipt holds, built piece by piece so a test can break one.
struct Parts {
    operation: &'static str,
    /// Signs the request.
    signer: Ed25519SigningKey,
    /// The fingerprint the request names.
    named_signer: String,
    /// The key the receipt records.
    recorded_key: Option<String>,
    grant: Option<&'static str>,
    result: Value,
}

impl Parts {
    fn proper() -> Self {
        let signer = person();
        Self {
            operation: UPDATE_OPERATION,
            named_signer: fingerprint_of(&signer),
            recorded_key: Some(signer.public_key().to_tagged_string()),
            signer,
            grant: Some(GRANT),
            result: prepared_result(&"d".repeat(64), &"e".repeat(64), &"f".repeat(64)),
        }
    }

    fn receipt(self) -> SignedReceipt {
        let node = signing_key_from_seed(&[6; 32]);
        let request = SignedRequest::sign(
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: "a".repeat(64),
                signer_fingerprint: self.named_signer,
                signer_grant_digest: self.grant.map(str::to_owned),
                signer_origin_site_id: None,
                operation: self.operation.to_owned(),
                arguments: json!({}),
                inputs: BTreeMap::new(),
                expected_result: BTreeMap::new(),
                precondition: BTreeMap::new(),
                issued_at: "2026-12-24T00:00:00Z".to_owned(),
                not_after: "2026-12-24T01:00:00Z".to_owned(),
            },
            &self.signer,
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
                result: self.result,
                discarded_grant_digests: Vec::new(),
                signer_public_key: self.recorded_key,
                recorded_at: "2026-12-24T00:00:00Z".to_owned(),
            },
            &node,
        )
        .unwrap()
    }
}

fn run(receipt: Option<SignedReceipt>, successor: Option<&str>) -> Result<AppliedUpdate, Refusal> {
    let digest = receipt
        .as_ref()
        .map(|r| r.body.request_digest.clone())
        .unwrap_or_else(|| "1".repeat(64));
    judge(
        receipt,
        &digest,
        &fingerprint_of(&person()),
        successor,
        |grant| grant == GRANT,
    )
}

#[test]
fn a_prepared_update_by_the_named_signer_is_proved_with_no_grant_read() {
    let proof = run(Some(Parts::proper().receipt()), Some(&"d".repeat(64))).unwrap();
    assert_eq!(proof.signer_fingerprint(), fingerprint_of(&person()));
    assert_eq!(proof.successor_completion_digest(), "d".repeat(64));
    assert_eq!(proof.expected_bundle_set(), "f".repeat(64));
    // judge reads the receipt and the log only; no grant file or trust record
    // enters, so a grant removed since changes nothing about the answer.
}

#[test]
fn every_way_a_request_is_not_an_applied_update_is_refused_with_its_own_reason() {
    let other = signing_key_from_seed(&[8; 32]);
    let mut other_op = Parts::proper();
    other_op.operation = "node.bundle.apply-staged";
    let mut other_signer = Parts::proper();
    other_signer.named_signer = "someone-else".into();
    let mut refused = Parts::proper();
    refused.result = json!({"outcome": "refused", "code": "bundle_set_update_unstaged"});
    let mut wrong_grant = Parts::proper();
    wrong_grant.grant = Some("1111111111111111111111111111111111111111111111111111111111111111");
    // A valid node signature over a request another key signed.
    let mut forged = Parts::proper();
    forged.signer = other.clone();
    // A recorded key that is not the signer's.
    let mut key_differs = Parts::proper();
    key_differs.recorded_key = Some(other.public_key().to_tagged_string());
    let mut no_key = Parts::proper();
    no_key.recorded_key = None;
    let cases: Vec<(Option<SignedReceipt>, Option<String>, Refusal)> = vec![
        (None, None, Refusal::NoReceipt),
        (Some(other_op.receipt()), None, Refusal::OtherOperation),
        (Some(other_signer.receipt()), None, Refusal::SignerDiffers),
        (Some(key_differs.receipt()), None, Refusal::SignerKeyDiffers),
        (Some(no_key.receipt()), None, Refusal::SignerKeyDiffers),
        (
            Some(forged.receipt()),
            None,
            Refusal::RequestSignatureInvalid,
        ),
        (Some(refused.receipt()), None, Refusal::NotPrepared),
        (
            Some(Parts::proper().receipt()),
            Some("0".repeat(64)),
            Refusal::SuccessorDiffers,
        ),
        (Some(wrong_grant.receipt()), None, Refusal::GrantNotInLog),
    ];
    for (found, successor, expected) in cases {
        assert_eq!(run(found, successor.as_deref()).unwrap_err(), expected);
    }
}

#[test]
fn a_receipt_for_another_request_digest_is_not_this_requests_proof() {
    let receipt = Parts::proper().receipt();
    let error = judge(
        Some(receipt),
        &"7".repeat(64),
        &fingerprint_of(&person()),
        None,
        |grant| grant == GRANT,
    )
    .unwrap_err();
    assert_eq!(error, Refusal::RequestSignatureInvalid);
}

#[test]
fn a_receipt_without_a_signer_key_keeps_its_old_bytes() {
    let mut parts = Parts::proper();
    parts.recorded_key = None;
    let text = serde_json::to_string(&parts.receipt()).unwrap();
    assert!(!text.contains("signer_public_key"), "{text}");
    let back: SignedReceipt = serde_json::from_str(&text).unwrap();
    assert!(back.body.signer_public_key.is_none());
}

#[test]
fn a_key_the_handler_hands_back_must_be_the_request_signers() {
    let request = Parts::proper().receipt().body.request;
    let own = person().public_key().to_tagged_string();
    let other = signing_key_from_seed(&[8; 32])
        .public_key()
        .to_tagged_string();
    super::super::apply::check_prepared_signer_key(&request, Some(&own)).unwrap();
    super::super::apply::check_prepared_signer_key(&request, None).unwrap();
    assert!(super::super::apply::check_prepared_signer_key(&request, Some(&other)).is_err());
    assert!(super::super::apply::check_prepared_signer_key(&request, Some("not a key")).is_err());
}
