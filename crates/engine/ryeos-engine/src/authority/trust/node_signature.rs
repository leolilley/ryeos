//! The refusal text for a node document whose signature line did not verify.

use crate::contracts::SignatureHeader;
use lillux::crypto::PublicKey;

/// Why a node document's signature line did not verify under `node_key`: the
/// refusal's own code first. A line in the form used before the signature
/// envelope has no algorithm tag and is refused `signature_malformed`; the text
/// then says the file cannot be re-signed in place and the node is set up
/// again, because a node's own files are signed only by its own key.
pub(crate) fn node_signature_refusal(header: &SignatureHeader, node_key: &PublicKey) -> String {
    use lillux::signature::envelope::{LineDomain, verify_field};
    match verify_field(
        node_key,
        LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
    ) {
        Ok(()) => "Ed25519 signature verification failed".to_owned(),
        Err(refusal) => match old_form_advice(refusal.code()) {
            Some(advice) => format!("{}: {advice}", refusal.code()),
            None => format!("{}: Ed25519 signature verification failed", refusal.code()),
        },
    }
}

/// What to do about a node's own file whose signature was refused with
/// `code`: only a line in the form used before the signature envelope
/// (`signature_malformed`) has advice, because such a file cannot be re-signed
/// in place. Every node-file reader appends this one text.
pub fn old_form_advice(code: &str) -> Option<&'static str> {
    (code == "signature_malformed").then_some(
        "the signature is in the form used before this release; a node's own files \
         cannot be re-signed in place, so set the node up again (stop it, move its app \
         root aside, install this release and run ryeos)",
    )
}

#[cfg(test)]
#[path = "node_signature_tests.rs"]
mod tests;
