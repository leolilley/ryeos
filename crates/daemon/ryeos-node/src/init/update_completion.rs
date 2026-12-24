//! The successor completion a `node.bundle-set.update` writes.
//!
//! The node signs the successor under the person's own signed request. The
//! successor carries the request, the proof (the signer's key, the grant's
//! authority-log position and the node's prepared record) and the digest of
//! that proof inside `body.authority`, so a boot verifies it from the
//! document alone. It copies the previous completion's `operator_fingerprint`
//! as data and decides nothing from it.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, bail};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::bundle_set_transaction::PreparedBundleSetAction;

use super::update_proof::{
    GrantPosition, PREPARED_SCHEMA, PreparedAttestationBody, UpdateProof, sign_prepared,
};
use super::{
    INIT_COMPLETION_MAX_BYTES, InitCompletionDocument, ProspectiveInitCompletion,
    read_sealed_completion, registration_digests, require_lower_hex_digest,
};
use crate::apply_authority::Authority;
use crate::offline_operation::contract::SignedRequest;

/// What the apply learned from the verified request and the authority log.
pub struct UpdateSuccessorInput<'a> {
    pub node: &'a Ed25519SigningKey,
    pub request: &'a SignedRequest,
    /// The signer's public key as the applier verified the request under it.
    pub signer_public_key: String,
    pub grant_position: GrantPosition,
    pub expected_bundle_set: String,
    pub actions: &'a [PreparedBundleSetAction],
    /// `ActiveBundleSelection::digest` of the record the update activates.
    pub active_selection_digest: String,
}

/// How the head completion was authorized, in words for `ryeos node doctor`:
/// `key <fingerprint>` for a completion a person's own key signed in their
/// own process, after its grant was judged, `node under request
/// <digest>` for one the node signed under a person's request, with
/// `, with an update proof` when the request was a bundle-set update.
pub fn describe_authority(authority: &Authority) -> String {
    match authority {
        Authority::Key {
            key_fingerprint, ..
        } => format!("key {key_fingerprint}"),
        Authority::Node => "node".to_owned(),
        Authority::NodeUnderRequest {
            request_digest,
            proof_digest,
        } => {
            let proof = if proof_digest.is_some() {
                ", with an update proof"
            } else {
                ""
            };
            format!("node under request {request_digest}{proof}")
        }
    }
}

/// How the head completion on disk was authorized, or none for an
/// uninitialized node. It reads the sealed record only; `verify_init_completion`
/// is what judges it.
pub fn head_completion_authority(app_root: &Path) -> Result<Option<String>> {
    Ok(read_sealed_completion(app_root)?
        .map(|sealed| describe_authority(&sealed.document.body.authority)))
}

/// Build, but do not publish, the successor completion's exact bytes.
pub fn prepare_bundle_set_update_completion(
    app_root: &Path,
    input: UpdateSuccessorInput<'_>,
) -> Result<ProspectiveInitCompletion> {
    if input.actions.is_empty() || input.actions.len() > 256 {
        bail!("a successor completion requires a bounded nonempty action set");
    }
    let sealed = read_sealed_completion(app_root)?
        .context("a successor completion requires a sealed completion to succeed")?;
    let mut future = registration_digests(app_root)?;
    let mut names = BTreeSet::new();
    for action in input.actions {
        if !names.insert(action.bundle_name.as_str()) {
            bail!("the bundle-set actions repeat a bundle name");
        }
        if future.get(&action.bundle_name).map(String::as_str)
            != action.old_registration_digest.as_deref()
        {
            bail!(
                "the registration predecessor disagrees for {}",
                action.bundle_name
            );
        }
        match &action.new_registration_digest {
            Some(digest) => {
                require_lower_hex_digest("registration digest", digest)?;
                future.insert(action.bundle_name.clone(), digest.clone());
            }
            None => {
                future.remove(&action.bundle_name);
            }
        }
    }
    let request_digest = input.request.digest()?;
    let node_fingerprint = sealed.document.body.node_fingerprint.clone();
    let prepared = sign_prepared(
        input.node,
        PreparedAttestationBody {
            schema: PREPARED_SCHEMA.to_owned(),
            node_fingerprint,
            request_digest: request_digest.clone(),
            expected_bundle_set: input.expected_bundle_set,
            registration_digests: future.clone(),
        },
    )?;
    let proof = UpdateProof {
        signer_public_key: input.signer_public_key,
        grant_position: input.grant_position,
        prepared,
    };
    let mut body = sealed.document.body.clone();
    body.registration_digests = future;
    body.active_selection_digest = Some(input.active_selection_digest);
    body.authority = Authority::NodeUnderRequest {
        request_digest,
        proof_digest: Some(proof.digest()?),
    };
    body.previous_completion_digest = Some(super::completion_chain::tagged(&lillux::sha256_hex(
        &sealed.bytes,
    )));
    let canonical = lillux::canonical_json(&serde_json::to_value(&body)?)?;
    let document = InitCompletionDocument {
        signature: crate::offline_operation::contract::encode_signature(
            &input.node.sign(canonical.as_bytes()),
        ),
        body,
        request: Some(input.request.clone()),
        update_proof: Some(proof),
        node_seal: None,
    };
    let bytes = serde_json::to_vec_pretty(&document)?;
    if bytes.len() as u64 > INIT_COMPLETION_MAX_BYTES {
        bail!("the successor completion exceeds its size limit");
    }
    Ok(ProspectiveInitCompletion {
        document_hash: lillux::sha256_hex(&bytes),
        bytes,
    })
}
