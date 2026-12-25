//! The successor completion a `node.registrations.reissue` writes.
//!
//! Re-signing a registration moves its digest, and the init completion pins
//! those digests, so a node whose registrations were re-issued would refuse
//! to start. The root completion is never rewritten. The re-issue appends one
//! successor link, signed by the node under the person's own signed request,
//! that changes the digest of registrations the completion already names and
//! nothing else. The link is staged unpublished first, the registrations are
//! replaced, and publishing the link as the head is the commit point, so a
//! kill at any step is finished by a rerun.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use lillux::crypto::Ed25519SigningKey;

use super::completion_chain::{self, Link, tagged};
use super::{
    INIT_COMPLETION_MAX_BYTES, InitCompletionDocument, ProspectiveInitCompletion,
    init_completion_path, read_sealed_completion,
};
use crate::apply_authority::Authority;
use crate::offline_operation::contract::SignedRequest;

pub(crate) use completion_chain::RECEIPT_SUCCESSOR_KEY;

/// The operation whose request authorizes this successor.
pub const REISSUE_OPERATION: &str = "node.registrations.reissue";

/// Build, but do not write, the successor completion for `digests`. `None`
/// when the node has no completion, or when `digests` are what the head
/// already pins and no successor is needed.
pub fn prepare_reissue_completion(
    app_root: &Path,
    node: &Ed25519SigningKey,
    request: &SignedRequest,
    digests: BTreeMap<String, String>,
) -> Result<Option<ProspectiveInitCompletion>> {
    let Some(sealed) = read_sealed_completion(app_root)? else {
        return Ok(None);
    };
    if sealed.document.body.registration_digests == digests {
        return Ok(None);
    }
    let mut body = sealed.document.body.clone();
    body.registration_digests = digests;
    body.authority = Authority::NodeUnderRequest {
        request_digest: request.digest()?,
        proof_digest: None,
    };
    body.previous_completion_digest = Some(tagged(&lillux::sha256_hex(&sealed.bytes)));
    let canonical = lillux::canonical_json(&serde_json::to_value(&body)?)?;
    let document = InitCompletionDocument {
        signature: crate::offline_operation::contract::encode_signature(
            &node.sign(canonical.as_bytes()),
        ),
        body,
        request: Some(request.clone()),
        update_proof: None,
        node_seal: None,
    };
    let bytes = serde_json::to_vec_pretty(&document)?;
    if bytes.len() as u64 > INIT_COMPLETION_MAX_BYTES {
        bail!("the successor completion exceeds its size limit");
    }
    Ok(Some(ProspectiveInitCompletion {
        document_hash: lillux::sha256_hex(&bytes),
        bytes,
    }))
}

/// The digest of the head completion's bytes, or none for an uninitialized
/// node.
pub fn head_digest(app_root: &Path) -> Result<Option<String>> {
    Ok(lillux::read_optional_regular_file_bounded_no_follow(
        &init_completion_path(app_root),
        INIT_COMPLETION_MAX_BYTES,
    )?
    .map(|bytes| lillux::sha256_hex(&bytes)))
}

fn paths_and_pinned(app_root: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf, Link)> {
    let head_path = init_completion_path(app_root);
    let onboarding = head_path
        .parent()
        .context("the completion record has no directory")?
        .to_path_buf();
    let bytes = lillux::read_regular_file_bounded_no_follow(&head_path, INIT_COMPLETION_MAX_BYTES)?;
    Ok((head_path, onboarding, Link::parse(bytes)?))
}

/// Write the successor's link file beside the chain, unpublished.
pub fn stage_reissue_successor(
    app_root: &Path,
    successor: &ProspectiveInitCompletion,
) -> Result<()> {
    let (head_path, onboarding, pinned) = paths_and_pinned(app_root)?;
    completion_chain::stage_successor(
        &onboarding,
        &head_path,
        &pinned,
        &Link::parse(successor.bytes.clone())?,
    )
}

/// Publish the staged successor as the head record.
pub fn publish_reissue_successor(
    app_root: &Path,
    successor: &ProspectiveInitCompletion,
) -> Result<()> {
    completion_chain::publish_head(
        &init_completion_path(app_root),
        &Link::parse(successor.bytes.clone())?,
    )
}
