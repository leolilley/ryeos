//! The one check that an applied `node.bundle-set.update` request stands
//! behind a node-signed document.
//!
//! Both verifiers that accept a node-signed form of a document the operator
//! used to sign (the active deployment selection and the init completion's
//! successor link) call [`check`], and only a value [`check`] returns can be
//! handed to either: [`AppliedUpdate`] has no public constructor. Boot never
//! judges the signer's grant again; it asks that the grant digest the request
//! was applied under is in the authority log, so a grant revoked after the
//! apply does not stop the node.

use anyhow::Result;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use super::apply::{Ledger, LedgerState};
use super::contract::SignedReceipt;
use super::store::Store;

/// The operation whose receipts this module reads.
pub const UPDATE_OPERATION: &str = "node.bundle-set.update";

/// What the receipt of a prepared update records as its outcome.
pub const OUTCOME_PREPARED: &str = "prepared";

/// What a receipt-first update writes as its result: the digest of the
/// successor completion the effect will write and of the prepared record that
/// holds it, and the bundle set the update leaves.
pub fn prepared_result(
    successor_completion_digest: &str,
    prepared_digest: &str,
    expected_bundle_set: &str,
) -> Value {
    json!({
        "outcome": OUTCOME_PREPARED,
        "successor_completion_digest": successor_completion_digest,
        "prepared_digest": prepared_digest,
        "expected_bundle_set": expected_bundle_set,
    })
}

/// Why a request is not an applied update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No receipt for that request digest.
    NoReceipt,
    /// A receipt exists for another operation.
    OtherOperation,
    /// The receipt's signer is not the one named.
    SignerDiffers,
    /// The receipt records no signer key, or one whose fingerprint is not the
    /// signer's.
    SignerKeyDiffers,
    /// The embedded request does not verify under the recorded key, or is not
    /// the request the receipt and the caller name.
    RequestSignatureInvalid,
    /// The receipt does not record a prepared update (a refusal or another
    /// shape).
    NotPrepared,
    /// The receipt names another successor than the document carries.
    SuccessorDiffers,
    /// The grant digest the request was applied under is not in the authority
    /// log.
    GrantNotInLog,
    /// The ledger or the log could not be read.
    Unreadable(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReceipt => f.write_str("no receipt for that request"),
            Self::OtherOperation => {
                f.write_str("the receipt is for an operation other than a bundle-set update")
            }
            Self::SignerDiffers => f.write_str("the receipt's signer is not the one named"),
            Self::SignerKeyDiffers => f.write_str(
                "the receipt's recorded signer key is missing or is not the signer's key",
            ),
            Self::RequestSignatureInvalid => {
                f.write_str("the request's signature does not verify under the recorded key")
            }
            Self::NotPrepared => f.write_str("the receipt does not record a prepared update"),
            Self::SuccessorDiffers => f.write_str("the receipt names another successor completion"),
            Self::GrantNotInLog => {
                f.write_str("the signer's grant digest is not in the authority log")
            }
            Self::Unreadable(why) => write!(f, "the ledger or the log is unreadable: {why}"),
        }
    }
}

impl std::error::Error for Refusal {}

/// Proof that an applied update exists. Only [`check`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedUpdate {
    request_digest: String,
    signer_fingerprint: String,
    successor_completion_digest: String,
    expected_bundle_set: String,
}

impl AppliedUpdate {
    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }
    pub fn signer_fingerprint(&self) -> &str {
        &self.signer_fingerprint
    }
    pub fn successor_completion_digest(&self) -> &str {
        &self.successor_completion_digest
    }
    pub fn expected_bundle_set(&self) -> &str {
        &self.expected_bundle_set
    }
}

#[cfg(test)]
impl AppliedUpdate {
    /// A proof for a unit test of a consumer; nothing outside tests can make
    /// one without [`check`].
    pub(crate) fn for_test(
        request_digest: &str,
        signer_fingerprint: &str,
        successor_completion_digest: &str,
        expected_bundle_set: &str,
    ) -> Self {
        Self {
            request_digest: request_digest.to_owned(),
            signer_fingerprint: signer_fingerprint.to_owned(),
            successor_completion_digest: successor_completion_digest.to_owned(),
            expected_bundle_set: expected_bundle_set.to_owned(),
        }
    }
}

/// What is judged about one receipt, with the ledger and the log already read.
fn judge(
    receipt: Option<SignedReceipt>,
    request_digest: &str,
    signer_fingerprint: &str,
    successor: Option<&str>,
    grant_in_log: impl Fn(&str) -> bool,
) -> Result<AppliedUpdate, Refusal> {
    let receipt = receipt.ok_or(Refusal::NoReceipt)?;
    let body = &receipt.body.request.body;
    if body.operation != UPDATE_OPERATION {
        return Err(Refusal::OtherOperation);
    }
    if body.signer_fingerprint != signer_fingerprint {
        return Err(Refusal::SignerDiffers);
    }
    // The person's own signature, not the node's word for it: the key the
    // receipt recorded must be the signer's, and the request must verify under
    // it. No grant or trust record is read, so a grant revoked since does not
    // change the answer.
    let key = receipt
        .body
        .signer_public_key
        .as_deref()
        .and_then(|text| lillux::crypto::PublicKey::parse(text).ok())
        .filter(|key| lillux::crypto::fingerprint(key) == signer_fingerprint)
        .ok_or(Refusal::SignerKeyDiffers)?;
    if receipt.body.request.digest().ok().as_deref() != Some(request_digest)
        || receipt.body.request_digest != request_digest
        || receipt.body.request.verify_signature(&key).is_err()
    {
        return Err(Refusal::RequestSignatureInvalid);
    }
    let result = &receipt.body.result;
    if result.get("outcome").and_then(Value::as_str) != Some(OUTCOME_PREPARED) {
        return Err(Refusal::NotPrepared);
    }
    let text = |key: &str| result.get(key).and_then(Value::as_str).map(str::to_owned);
    let (Some(recorded), Some(expected_bundle_set)) = (
        text("successor_completion_digest"),
        text("expected_bundle_set"),
    ) else {
        return Err(Refusal::NotPrepared);
    };
    if successor.is_some_and(|wanted| wanted != recorded) {
        return Err(Refusal::SuccessorDiffers);
    }
    match &body.signer_grant_digest {
        Some(grant) if grant_in_log(grant) => {}
        // The operator signs under its own key and names no grant.
        None => {}
        Some(_) => return Err(Refusal::GrantNotInLog),
    }
    Ok(AppliedUpdate {
        request_digest: receipt.body.request_digest.clone(),
        signer_fingerprint: signer_fingerprint.to_owned(),
        successor_completion_digest: recorded,
        expected_bundle_set,
    })
}

/// Check that `request_digest` is an applied `node.bundle-set.update` signed
/// by `signer_fingerprint`, and, when `successor` is given, that its receipt
/// names exactly that successor completion.
pub fn check(
    app_root: &std::path::Path,
    node: &NodeIdentity,
    request_digest: &str,
    signer_fingerprint: &str,
    successor: Option<&str>,
) -> Result<AppliedUpdate, Refusal> {
    let unreadable = |error: anyhow::Error| Refusal::Unreadable(format!("{error:#}"));
    let store = Store::for_app_root(app_root);
    let ledger = Ledger::new(&store, node);
    let state: LedgerState = ledger.load().map_err(unreadable)?;
    let receipt = ledger
        .find_receipt(&state, request_digest)
        .map_err(unreadable)?;
    let log =
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(app_root, node.verifying_key())
            .map_err(unreadable)?;
    judge(
        receipt,
        request_digest,
        signer_fingerprint,
        successor,
        |grant| {
            log.entries().iter().any(|entry| {
                entry
                    .body
                    .as_ref()
                    .is_some_and(|b| b.after.as_deref() == Some(grant))
            })
        },
    )
}

#[cfg(test)]
#[path = "applied_update_tests.rs"]
mod tests;
