//! The proof an init-completion successor carries for a
//! `node.bundle-set.update`, so boot can verify the link from the document
//! alone: no ledger receipt and no live authority-log body.
//!
//! The proof holds the signer's public key, where in the authority log the
//! signer's grant digest stood when the update was applied, and a prepared
//! record the node signed in its own domain. The completion's
//! `body.authority.proof_digest` is the digest of the canonical proof, so the
//! node's signature over the body covers everything here.

use std::collections::BTreeMap;

use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_node_runtime::authority_log::position::PositionRefusal;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::offline_operation::contract::{SignedRequest, decode_signature, encode_signature};

/// The prepared record's own schema.
pub const PREPARED_SCHEMA: &str = "ryeos.bundle-set-update-prepared-attestation/v1";

/// The domain the prepared record is signed in. The signed bytes are this
/// line, a newline and the record's canonical body, so no other node-signed
/// document (whose bytes carry no such prefix) can stand in for it.
pub const PREPARED_DOMAIN: &str = "ryeos/bundle-set-update-prepared/v1";

/// What `prepare` signed: the person's set and the registration digests the
/// effect will write, for this node and this request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedAttestationBody {
    pub schema: String,
    pub node_fingerprint: String,
    pub request_digest: String,
    pub expected_bundle_set: String,
    pub registration_digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPrepared {
    pub body: PreparedAttestationBody,
    pub signature: String,
}

/// Where in the authority log the signer's grant digest stood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPosition {
    pub seq: u64,
    pub envelope_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProof {
    /// The signer's public key, tagged `<algorithm>:<base64>`.
    pub signer_public_key: String,
    pub grant_position: GrantPosition,
    pub prepared: SignedPrepared,
}

fn canonical(value: &impl Serialize) -> anyhow::Result<String> {
    Ok(lillux::canonical_json(&serde_json::to_value(value)?)?)
}

impl UpdateProof {
    /// The digest `body.authority.proof_digest` names: the SHA-256 of the
    /// proof in the same canonical form the bodies are signed in.
    pub fn digest(&self) -> anyhow::Result<String> {
        Ok(lillux::sha256_hex(canonical(self)?.as_bytes()))
    }
}

fn prepared_bytes(body: &PreparedAttestationBody) -> anyhow::Result<Vec<u8>> {
    Ok(format!("{PREPARED_DOMAIN}\n{}", canonical(body)?).into_bytes())
}

/// Sign the prepared record in its own domain.
pub fn sign_prepared(
    node: &Ed25519SigningKey,
    body: PreparedAttestationBody,
) -> anyhow::Result<SignedPrepared> {
    anyhow::ensure!(
        body.schema == PREPARED_SCHEMA,
        "the prepared record has an unknown schema"
    );
    let signature = encode_signature(&node.sign(&prepared_bytes(&body)?));
    Ok(SignedPrepared { body, signature })
}

/// Why a proof does not stand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofRefusal {
    /// The recorded key is not the request signer's, or is unreadable.
    SignerKey,
    /// The request's signature does not verify under the recorded key.
    RequestSignature,
    /// The prepared record is not signed by this node in its domain, or is for
    /// another node.
    PreparedSignature,
    /// The prepared record is for another request.
    PreparedRequest,
    /// The prepared record's set is not the one the signed request expects.
    PreparedSet,
    /// The link's registration digests are not the prepared record's.
    Registrations,
    /// The request names no grant digest, so no log position can hold it.
    GrantDigestMissing,
    /// The request is not a `node.bundle-set.update` for this node.
    RequestNotAnUpdateForThisNode,
    /// The grant position does not hold.
    Position(PositionRefusal),
}

impl std::fmt::Display for ProofRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignerKey => f.write_str("the recorded signer key is not the request signer's"),
            Self::RequestSignature => {
                f.write_str("the request's signature does not verify under the recorded key")
            }
            Self::PreparedSignature => {
                f.write_str("the prepared record is not signed by this node in its own domain")
            }
            Self::PreparedRequest => f.write_str("the prepared record is for another request"),
            Self::PreparedSet => f.write_str(
                "the prepared record's bundle set is not the one the signed request expects",
            ),
            Self::Registrations => {
                f.write_str("the successor's registration digests are not the prepared record's")
            }
            Self::GrantDigestMissing => {
                f.write_str("the request names no grant digest for the log position to hold")
            }
            Self::RequestNotAnUpdateForThisNode => {
                f.write_str("the request is not a bundle-set update for this node")
            }
            Self::Position(refusal) => write!(f, "{refusal}"),
        }
    }
}

/// A proof that has been checked. Only [`verify_update_proof`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdateProof {
    request_digest: String,
}

impl VerifiedUpdateProof {
    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }
}

/// What the prepared record says about the bundle set, which only an update
/// has: the set the request signed as its argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetRule {
    /// The prepared record names the `expected_bundle_set` the request signed.
    SignedArgument,
}

/// What the signer's own key and grant contribute to the proof a successor
/// carries, so boot verifies it from the document alone.
pub struct SignerProof {
    /// The signer's public key, tagged `<algorithm>:<base64>`.
    pub public_key: String,
    pub grant_position: GrantPosition,
}

/// Verify `proof` for `request` and a successor holding `registrations`,
/// against the node's key and a way to judge the grant position. No ledger,
/// grant file or trust record is read: a grant revoked since, a receipt
/// rotated away and a log body trimmed do not change the answer.
pub fn verify_update_proof(
    request: &SignedRequest,
    proof: &UpdateProof,
    node_key: &PublicKey,
    registrations: &BTreeMap<String, String>,
    position: &dyn Fn(&GrantPosition, &str) -> Result<(), PositionRefusal>,
) -> Result<VerifiedUpdateProof, ProofRefusal> {
    verify_proof(
        crate::offline_operation::applied_update::UPDATE_OPERATION,
        SetRule::SignedArgument,
        request,
        proof,
        node_key,
        registrations,
        position,
    )
}

/// The one proof check: the request is for `operation` on this node and its
/// signer's own key signed it, the node prepared exactly these registrations
/// for it, and the signer's grant stood in the authority log. What the
/// operation says about the bundle set is `set_rule`.
pub fn verify_proof(
    operation: &str,
    set_rule: SetRule,
    request: &SignedRequest,
    proof: &UpdateProof,
    node_key: &PublicKey,
    registrations: &BTreeMap<String, String>,
    position: &dyn Fn(&GrantPosition, &str) -> Result<(), PositionRefusal>,
) -> Result<VerifiedUpdateProof, ProofRefusal> {
    // Judged here directly, whatever list the caller looked the operation up
    // in: the request is for this node and is the operation.
    if request.body.operation != operation
        || request.body.node_fingerprint != ryeos_engine::trust::compute_fingerprint(node_key)
    {
        return Err(ProofRefusal::RequestNotAnUpdateForThisNode);
    }
    let key = PublicKey::parse(&proof.signer_public_key)
        .ok()
        .filter(|key| {
            ryeos_engine::trust::compute_fingerprint(key) == request.body.signer_fingerprint
        })
        .ok_or(ProofRefusal::SignerKey)?;
    request
        .verify_signature(&key)
        .map_err(|_| ProofRefusal::RequestSignature)?;
    let request_digest = request
        .digest()
        .map_err(|_| ProofRefusal::PreparedRequest)?;
    let prepared = &proof.prepared;
    let signature =
        decode_signature(&prepared.signature).map_err(|_| ProofRefusal::PreparedSignature)?;
    let bytes = prepared_bytes(&prepared.body).map_err(|_| ProofRefusal::PreparedSignature)?;
    if prepared.body.schema != PREPARED_SCHEMA
        || node_key.verify(&bytes, &signature).is_err()
        || prepared.body.node_fingerprint != ryeos_engine::trust::compute_fingerprint(node_key)
    {
        return Err(ProofRefusal::PreparedSignature);
    }
    if prepared.body.request_digest != request_digest {
        return Err(ProofRefusal::PreparedRequest);
    }
    let signed_set = match set_rule {
        SetRule::SignedArgument => request
            .body
            .arguments
            .get("expected_bundle_set")
            .and_then(Value::as_str),
    };
    if signed_set != Some(prepared.body.expected_bundle_set.as_str()) {
        return Err(ProofRefusal::PreparedSet);
    }
    if &prepared.body.registration_digests != registrations {
        return Err(ProofRefusal::Registrations);
    }
    let grant = request
        .body
        .signer_grant_digest
        .as_deref()
        .ok_or(ProofRefusal::GrantDigestMissing)?;
    position(&proof.grant_position, grant).map_err(ProofRefusal::Position)?;
    Ok(VerifiedUpdateProof { request_digest })
}

#[cfg(test)]
#[path = "update_proof_tests.rs"]
mod tests;
