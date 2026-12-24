use lillux::crypto::signing_key_from_seed;

use super::*;
use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};

fn hex(c: char) -> String {
    c.to_string().repeat(64)
}

struct Fixture {
    node: Ed25519SigningKey,
    request: SignedRequest,
    registrations: BTreeMap<String, String>,
    proof: UpdateProof,
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    ryeos_engine::trust::compute_fingerprint(&key.public_key())
}

fn fixture() -> Fixture {
    let node = signing_key_from_seed(&[1; 32]);
    let person = signing_key_from_seed(&[2; 32]);
    let request = SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: fingerprint(&node),
            signer_fingerprint: fingerprint(&person),
            signer_grant_digest: Some(hex('g')),
            signer_origin_site_id: None,
            operation: "node.bundle-set.update".to_owned(),
            arguments: serde_json::json!({ "expected_bundle_set": hex('e') }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            not_after: "2026-12-24T01:00:00Z".to_owned(),
        },
        &person,
    )
    .unwrap();
    let registrations = BTreeMap::from([("core".to_owned(), hex('a')), ("x".to_owned(), hex('b'))]);
    let prepared = sign_prepared(
        &node,
        PreparedAttestationBody {
            schema: PREPARED_SCHEMA.to_owned(),
            node_fingerprint: fingerprint(&node),
            request_digest: request.digest().unwrap(),
            expected_bundle_set: hex('e'),
            registration_digests: registrations.clone(),
        },
    )
    .unwrap();
    let proof = UpdateProof {
        signer_public_key: person.public_key().to_tagged_string(),
        grant_position: GrantPosition {
            seq: 3,
            envelope_hash: hex('h'),
        },
        prepared,
    };
    Fixture {
        node,
        request,
        registrations,
        proof,
    }
}

fn run(
    f: &Fixture,
    request: &SignedRequest,
    proof: &UpdateProof,
    regs: &BTreeMap<String, String>,
) -> Result<VerifiedUpdateProof, ProofRefusal> {
    verify_update_proof(
        request,
        proof,
        &f.node.public_key(),
        regs,
        &|position, grant| {
            assert_eq!(position.seq, 3);
            assert_eq!(grant, hex('g'));
            Ok(())
        },
    )
}

#[test]
fn a_proof_for_the_request_and_the_registrations_it_prepared_verifies() {
    let f = fixture();
    let verified = run(&f, &f.request, &f.proof, &f.registrations).unwrap();
    assert_eq!(verified.request_digest(), f.request.digest().unwrap());
}

#[test]
fn every_part_of_the_proof_is_refused_with_its_own_reason() {
    let f = fixture();
    // The recorded key is another key's.
    let mut other_key = f.proof.clone();
    other_key.signer_public_key = signing_key_from_seed(&[9; 32])
        .public_key()
        .to_tagged_string();
    assert_eq!(
        run(&f, &f.request, &other_key, &f.registrations),
        Err(ProofRefusal::SignerKey)
    );
    // The request is signed by another key than the one recorded and named.
    let forged = SignedRequest {
        body: f.request.body.clone(),
        signature: SignedRequest::sign(f.request.body.clone(), &signing_key_from_seed(&[9; 32]))
            .unwrap()
            .signature,
    };
    assert_eq!(
        run(&f, &forged, &f.proof, &f.registrations),
        Err(ProofRefusal::RequestSignature)
    );
    // The prepared record is for another request.
    let mut other_request = f.proof.clone();
    other_request.prepared = sign_prepared(
        &f.node,
        PreparedAttestationBody {
            request_digest: hex('r'),
            ..f.proof.prepared.body.clone()
        },
    )
    .unwrap();
    assert_eq!(
        run(&f, &f.request, &other_request, &f.registrations),
        Err(ProofRefusal::PreparedRequest)
    );
    // The prepared record names another set than the signed request.
    let mut other_set = f.proof.clone();
    other_set.prepared = sign_prepared(
        &f.node,
        PreparedAttestationBody {
            expected_bundle_set: hex('z'),
            ..f.proof.prepared.body.clone()
        },
    )
    .unwrap();
    assert_eq!(
        run(&f, &f.request, &other_set, &f.registrations),
        Err(ProofRefusal::PreparedSet)
    );
    // The successor's registrations are not the prepared record's.
    let mut changed = f.registrations.clone();
    changed.insert("x".into(), hex('c'));
    assert_eq!(
        run(&f, &f.request, &f.proof, &changed),
        Err(ProofRefusal::Registrations)
    );
    // The grant position is refused by the log.
    let refused = verify_update_proof(
        &f.request,
        &f.proof,
        &f.node.public_key(),
        &f.registrations,
        &|_, _| Err(PositionRefusal::PastHead),
    );
    assert_eq!(
        refused,
        Err(ProofRefusal::Position(PositionRefusal::PastHead))
    );
}

#[test]
fn a_request_with_no_grant_digest_or_for_another_operation_or_node_is_refused() {
    let f = fixture();
    let resign = |edit: &dyn Fn(&mut RequestBody)| {
        let mut body = f.request.body.clone();
        edit(&mut body);
        let person = signing_key_from_seed(&[2; 32]);
        SignedRequest::sign(body, &person).unwrap()
    };
    // No grant digest: the position check would have nothing to compare.
    let no_grant = resign(&|b| b.signer_grant_digest = None);
    let mut proof = f.proof.clone();
    proof.prepared = sign_prepared(
        &f.node,
        PreparedAttestationBody {
            request_digest: no_grant.digest().unwrap(),
            ..f.proof.prepared.body.clone()
        },
    )
    .unwrap();
    assert_eq!(
        run(&f, &no_grant, &proof, &f.registrations),
        Err(ProofRefusal::GrantDigestMissing)
    );
    // Another operation, and another node.
    for other in [
        resign(&|b| b.operation = "node.bundle.apply-staged".to_owned()),
        resign(&|b| b.node_fingerprint = "f".repeat(64)),
    ] {
        assert_eq!(
            run(&f, &other, &f.proof, &f.registrations),
            Err(ProofRefusal::RequestNotAnUpdateForThisNode)
        );
    }
}

#[test]
fn the_prepared_record_stands_only_in_its_own_domain_for_this_node() {
    let f = fixture();
    // The node's signature over the same canonical body without the domain
    // line is some other document's signature and does not stand in.
    let body = f.proof.prepared.body.clone();
    let bare = encode_signature(&f.node.sign(canonical(&body).unwrap().as_bytes()));
    let mut undomained = f.proof.clone();
    undomained.prepared = SignedPrepared {
        body: body.clone(),
        signature: bare,
    };
    assert_eq!(
        run(&f, &f.request, &undomained, &f.registrations),
        Err(ProofRefusal::PreparedSignature)
    );
    // Another node's key does not stand in, and neither does a record that
    // names another node.
    let other_node = signing_key_from_seed(&[8; 32]);
    let mut by_other = f.proof.clone();
    by_other.prepared = sign_prepared(&other_node, body.clone()).unwrap();
    assert_eq!(
        run(&f, &f.request, &by_other, &f.registrations),
        Err(ProofRefusal::PreparedSignature)
    );
    let mut for_other = f.proof.clone();
    for_other.prepared = sign_prepared(
        &f.node,
        PreparedAttestationBody {
            node_fingerprint: fingerprint(&other_node),
            ..body
        },
    )
    .unwrap();
    assert_eq!(
        run(&f, &f.request, &for_other, &f.registrations),
        Err(ProofRefusal::PreparedSignature)
    );
}

#[test]
fn the_proof_digest_is_pinned_and_a_changed_proof_changes_it() {
    let f = fixture();
    let digest = f.proof.digest().unwrap();
    assert_eq!(digest.len(), 64);
    assert_eq!(digest, f.proof.clone().digest().unwrap());
    // Golden: keys are seed-derived and Ed25519 signing is deterministic, so
    // the canonical proof and its digest are fixed.
    assert_eq!(digest, GOLDEN_PROOF_DIGEST, "proof digest vector changed");
    let mut moved = f.proof.clone();
    moved.grant_position.seq += 1;
    assert_ne!(moved.digest().unwrap(), digest);
    let mut resigned = f.proof.clone();
    resigned.prepared = sign_prepared(
        &f.node,
        PreparedAttestationBody {
            expected_bundle_set: hex('y'),
            ..f.proof.prepared.body.clone()
        },
    )
    .unwrap();
    assert_ne!(resigned.digest().unwrap(), digest);
}

const GOLDEN_PROOF_DIGEST: &str =
    "06b3b5d3bdd8612956f3c9532eef89c5b28a466f7d75445b967b99460c99428e";

/// The completion document as the release before this one read it: unknown
/// fields refused, no `update_proof`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PreviousDocument {
    body: serde_json::Value,
    #[serde(default)]
    request: Option<serde_json::Value>,
    signature: String,
}

#[test]
fn a_strict_copy_of_the_previous_parser_refuses_a_proof_typed_and_reads_a_document_without_one() {
    let without = serde_json::json!({ "body": {}, "signature": "s" });
    PreviousDocument::deserialize_from(&without).unwrap();
    let with = serde_json::json!({ "body": {}, "signature": "s", "update_proof": {} });
    let error = PreviousDocument::deserialize_from(&with).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `update_proof`"),
        "{error}"
    );
}

impl PreviousDocument {
    fn deserialize_from(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        serde_json::from_value(value.clone())
    }
}

/// Nothing that builds or judges an update by the person's request reads the
/// completion's `operator_fingerprint`: that field is data the successor
/// copies, never a decision. A read in code (not a comment) fails here.
#[test]
fn the_update_builders_and_judges_read_no_operator_fingerprint() {
    let files = [
        ("update_completion", include_str!("update_completion.rs")),
        ("update_proof", include_str!("update_proof.rs")),
        (
            "bundle_set_update_op",
            include_str!("../offline_operation/bundle_set_update_op.rs"),
        ),
        (
            "applied_update",
            include_str!("../offline_operation/applied_update.rs"),
        ),
        (
            "bundle_set_update_prepared",
            include_str!("../bundle_set_update_prepared.rs"),
        ),
        (
            "bundle_set_update_start",
            include_str!("../../../ryeos-api/src/remote/bundle_set_update_start.rs"),
        ),
    ];
    for (name, text) in files {
        for line in text.lines() {
            let code = line.trim_start();
            assert!(
                code.starts_with("//") || !code.contains("operator_fingerprint"),
                "{name} reads operator_fingerprint: {code}"
            );
        }
    }
}

#[test]
fn the_doctor_row_says_who_authorized_the_head_completion() {
    use crate::apply_authority::Authority;
    use crate::init::update_completion::describe_authority;
    assert_eq!(
        describe_authority(&Authority::Key {
            key_fingerprint: "k".repeat(64),
            grant_digest: "g".repeat(64),
        }),
        format!("key {}", "k".repeat(64))
    );
    assert_eq!(describe_authority(&Authority::Node), "node");
    let digest = "d".repeat(64);
    assert_eq!(
        describe_authority(&Authority::NodeUnderRequest {
            request_digest: digest.clone(),
            proof_digest: None,
        }),
        format!("node under request {digest}")
    );
    assert_eq!(
        describe_authority(&Authority::NodeUnderRequest {
            request_digest: digest.clone(),
            proof_digest: Some("p".repeat(64)),
        }),
        format!("node under request {digest}, with an update proof")
    );
}
