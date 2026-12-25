use std::sync::Arc;

use ryeos_state::signer::Signer;
use serde_json::json;

use super::*;

struct SeedSigner {
    key: lillux::crypto::Ed25519SigningKey,
    fingerprint: String,
}

impl SeedSigner {
    fn new(seed: u8) -> Self {
        let key = lillux::crypto::signing_key_from_seed(&[seed; 32]);
        let fingerprint = lillux::crypto::fingerprint(&key.public_key());
        Self { key, fingerprint }
    }
}

impl Signer for SeedSigner {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.key.sign(data).as_bytes().to_vec()
    }
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    fn verifying_key(&self) -> lillux::crypto::PublicKey {
        self.key.public_key()
    }
}

fn selection(signer: &SeedSigner, evidence: serde_json::Value) -> Attestation {
    Attestation::unsigned(
        "a".repeat(64),
        DEPLOYMENT_SELECTION_CLAIM.to_owned(),
        BUNDLE_DEPLOYMENT_POLICY.to_owned(),
        "2026-12-24T00:00:00Z".to_owned(),
        None,
        evidence,
    )
    .sign(signer)
    .unwrap()
}

/// A ledger that holds applied updates for exactly the pairs it was given.
struct Applied(Vec<(String, String)>);

impl AppliedUpdateLookup for Applied {
    fn proves(&self, request_digest: &str, signer_fingerprint: &str) -> anyhow::Result<()> {
        if self
            .0
            .iter()
            .any(|(digest, signer)| digest == request_digest && signer == signer_fingerprint)
        {
            Ok(())
        } else {
            bail!("no applied update for that request and signer")
        }
    }
}

const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn node_signed(
    operator: &SeedSigner,
    node: &SeedSigner,
    applied: Vec<(String, String)>,
) -> NodeSignedSelections {
    let _ = operator;
    NodeSignedSelections {
        fingerprint: node.fingerprint.clone(),
        key: node.key.public_key(),
        lookup: Arc::new(Applied(applied)),
    }
}

fn named(digest: &str, signer: &str) -> serde_json::Value {
    json!({ APPLIED_UPDATE_EVIDENCE_KEY: { "request_digest": digest, "signer_fingerprint": signer } })
}

fn verify(
    attestation: &Attestation,
    operator: &SeedSigner,
    node: Option<&NodeSignedSelections>,
) -> anyhow::Result<()> {
    verify_deployment_signature(
        attestation,
        &operator.fingerprint,
        &operator.key.public_key(),
        node,
    )
}

#[test]
fn an_operator_signed_selection_keeps_verifying_with_or_without_the_node_form() {
    let operator = SeedSigner::new(1);
    let node = SeedSigner::new(2);
    let old = selection(&operator, json!({ "set_hash": "x" }));
    verify(&old, &operator, None).unwrap();
    let with = node_signed(&operator, &node, Vec::new());
    verify(&old, &operator, Some(&with)).unwrap();
}

/// The bytes an operator-signed selection had before this change, signed
/// with fixed seeds, verify against the same operator key and still parse.
#[test]
fn an_operator_signed_selection_from_before_the_node_form_verifies_from_its_stored_bytes() {
    let operator = SeedSigner::new(1);
    let stored = selection(&operator, json!({ "set_hash": "x" }));
    let bytes = lillux::canonical_json(&serde_json::to_value(&stored).unwrap()).unwrap();
    let again: Attestation = serde_json::from_str(&bytes).unwrap();
    assert_eq!(
        lillux::canonical_json(&serde_json::to_value(&again).unwrap()).unwrap(),
        bytes
    );
    verify(&again, &operator, None).unwrap();
    // Signing is deterministic, so the stored form is stable.
    assert_eq!(
        lillux::canonical_json(
            &serde_json::to_value(selection(&operator, json!({ "set_hash": "x" }))).unwrap()
        )
        .unwrap(),
        bytes
    );
}

#[test]
fn a_node_signed_selection_stands_only_for_an_applied_update_by_the_named_signer() {
    let operator = SeedSigner::new(1);
    let node = SeedSigner::new(2);
    let signer = "s".repeat(64);
    let applied = vec![(DIGEST.to_owned(), signer.clone())];
    let ns = node_signed(&operator, &node, applied);
    verify(
        &selection(&node, named(DIGEST, &signer)),
        &operator,
        Some(&ns),
    )
    .unwrap();
}

#[test]
fn the_five_refusals_of_a_node_signed_selection() {
    let operator = SeedSigner::new(1);
    let node = SeedSigner::new(2);
    let signer = "s".repeat(64);
    let other_digest = "2".repeat(64);
    // The ledger holds an applied update for DIGEST/signer only; a different
    // operation's digest is simply a digest it does not hold.
    let ns = node_signed(&operator, &node, vec![(DIGEST.to_owned(), signer.clone())]);
    let cases: Vec<(&str, Attestation)> = vec![
        (
            "names no applied update",
            selection(&node, json!({ "set_hash": "x" })),
        ),
        (
            "unknown digest",
            selection(&node, named(&other_digest, &signer)),
        ),
        (
            "another operation's digest",
            selection(&node, named(&"3".repeat(64), &signer)),
        ),
        (
            "signer differs",
            selection(&node, named(DIGEST, &"t".repeat(64))),
        ),
        (
            "a refused request has no applied update",
            selection(&node, named(&"4".repeat(64), &signer)),
        ),
    ];
    for (label, attestation) in cases {
        assert!(
            verify(&attestation, &operator, Some(&ns)).is_err(),
            "{label}"
        );
    }
}

#[test]
fn a_node_signed_selection_is_refused_without_the_lookup_and_by_anyone_else() {
    let operator = SeedSigner::new(1);
    let node = SeedSigner::new(2);
    let stranger = SeedSigner::new(3);
    let signer = "s".repeat(64);
    let ns = node_signed(&operator, &node, vec![(DIGEST.to_owned(), signer.clone())]);
    let by_node = selection(&node, named(DIGEST, &signer));
    // A policy built without the node form is what an older reader is: the
    // old text, no other reading.
    let error = verify(&by_node, &operator, None).unwrap_err();
    assert!(
        format!("{error:#}").contains("violates explicit operator authorization"),
        "{error:#}"
    );
    // Neither the operator's nor the node's key: refused.
    let by_stranger = selection(&stranger, named(DIGEST, &signer));
    assert!(verify(&by_stranger, &operator, Some(&ns)).is_err());
    // Claiming the node's issuer with another key's signature: refused.
    let mut forged = selection(&stranger, named(DIGEST, &signer));
    forged.issuer = format!("fp:{}", node.fingerprint);
    assert!(verify(&forged, &operator, Some(&ns)).is_err());
}
