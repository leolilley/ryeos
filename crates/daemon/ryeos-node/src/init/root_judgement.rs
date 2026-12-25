//! Who signed a root completion, judged by the signer's grant and the
//! authority log.
//!
//! A root completion is signed by a key, or by the node under that key's
//! signed request. Boot asks which key that was and trusts it only when the
//! node's own records say the key held a logged grant:
//!
//! - a key-signed root names the grant it was signed under. The key comes
//!   from the signer's current grant file, must be the key the root names,
//!   and both the grant the root names and the file now in force must have a
//!   position in the log. A top-up or a renewal moves the file but leaves the
//!   root's grant in the log, so both are looked up and neither has to be
//!   the other;
//! - a root the node signed under a key rotation's request has no grant file
//!   for its signer any more. The rotation's own log entry names the retired
//!   key, the retired grant and the request, and the new grant's file is
//!   checked against what the entry issued.
//!
//! No signer registry is read: a key the registry once held says nothing here.

use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use lillux::crypto::PublicKey;
use ryeos_node_runtime::act_applier::ROTATE_KIND;
use ryeos_node_runtime::authority_log::{AuthorityLog, Entry};
use ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant;
use serde_json::Value;

use crate::apply_authority::Authority;
use crate::offline_operation::contract::SignedRequest;

/// The signer's grant is not in the authority log: the node was set up before
/// the log, or the log lost it. Re-running init as the holder records it.
pub(crate) const GRANT_UNRECORDED: &str = "completion_root_grant_unrecorded";

/// The signer holds no grant now (revoked, ended or removed), so there is no
/// key to verify the root's signature with.
pub(crate) const SIGNER_UNRECORDED: &str = "completion_root_signer_unrecorded";

/// A rotation's root whose rotation the log does not hold, or holds in a
/// form that does not match.
pub(crate) const ROTATION_UNRECORDED: &str = "completion_root_rotation_unrecorded";

/// The key that verifies a root completion's signature, or none for a root
/// the node signed alone, which no key stands behind.
pub(crate) fn root_signer(
    app_root: &Path,
    node_key: &PublicKey,
    authority: &Authority,
    request: Option<&SignedRequest>,
) -> Result<Option<PublicKey>> {
    match authority {
        Authority::Node => Ok(None),
        _ => root_signer_key(app_root, node_key, authority, request).map(Some),
    }
}

/// The key that verifies the signature of a root completion with `authority`
/// and `request`, after every check of the module's judgement.
fn root_signer_key(
    app_root: &Path,
    node_key: &PublicKey,
    authority: &Authority,
    request: Option<&SignedRequest>,
) -> Result<PublicKey> {
    let log = AuthorityLog::open_read(app_root, node_key).map_err(|error| {
        anyhow!("{GRANT_UNRECORDED}: the authority log does not read: {error:#}")
    })?;
    match authority {
        Authority::Key {
            key_fingerprint,
            grant_digest,
        } => held_key(app_root, &log, key_fingerprint, grant_digest),
        Authority::NodeUnderRequest { request_digest, .. } => {
            let request = request.context(
                "apply_authority_request_missing: the document names an authorizing request and \
                 carries none",
            )?;
            match rotation_entry(&log, request_digest)? {
                Some(entry) => rotated_key(app_root, &log, &entry, request),
                None => {
                    let grant_digest =
                        request.body.signer_grant_digest.as_deref().ok_or_else(|| {
                            anyhow!(
                                "{GRANT_UNRECORDED}: the authorizing request names no grant digest"
                            )
                        })?;
                    held_key(
                        app_root,
                        &log,
                        &request.body.signer_fingerprint,
                        grant_digest,
                    )
                }
            }
        }
        Authority::Node => bail!("the node alone holds no key to verify a root with"),
    }
}

fn load_grant(app_root: &Path, fingerprint: &str) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let node = crate::offline_operation::apply::node_identity(app_root)
        .map_err(|error| anyhow!("read the node identity to read a grant: {error}"))?
        .context("the node has no identity, so no grant can be read")?;
    ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        fingerprint,
        &crate::offline_operation::authorized_keys_dir(app_root),
        &node,
    )
    .map_err(|error| anyhow!("{SIGNER_UNRECORDED}: the grant of key {fingerprint}: {error:#}"))
}

/// A signer's key from its current grant, with the root's grant and the
/// current one both in the log.
fn held_key(
    app_root: &Path,
    log: &AuthorityLog,
    fingerprint: &str,
    grant_digest: &str,
) -> Result<PublicKey> {
    let grant = load_grant(app_root, fingerprint)?.ok_or_else(|| {
        anyhow!(
            "{SIGNER_UNRECORDED}: the key {fingerprint} that signed this node's completion holds \
             no grant now, so its signature cannot be checked; re-run `ryeos init` with a key \
             that still holds one"
        )
    })?;
    if ryeos_engine::trust::compute_fingerprint(&grant.public_key) != fingerprint {
        bail!("{SIGNER_UNRECORDED}: the grant at {fingerprint} holds another key");
    }
    for digest in [grant_digest, grant.source_file_hash.as_str()] {
        if log.grant_position(digest)?.is_none() {
            bail!(
                "{GRANT_UNRECORDED}: the grant {digest} of key {fingerprint} is not in the node's \
                 authority log; re-run `ryeos init` and confirm the digest it shows"
            );
        }
    }
    Ok(grant.public_key)
}

fn text<'a>(act: &'a Value, key: &str) -> Option<&'a str> {
    act.get(key).and_then(Value::as_str)
}

/// The one `grant_rotate` entry the request authorized.
fn rotation_entry(log: &AuthorityLog, request_digest: &str) -> Result<Option<Entry>> {
    let mut found = log.entries().iter().filter(|entry| {
        entry.envelope.kind == ROTATE_KIND
            && entry
                .body
                .as_ref()
                .is_some_and(|body| text(&body.act, "authorized_by") == Some(request_digest))
    });
    let first = found.next().cloned();
    if found.next().is_some() {
        bail!("{ROTATION_UNRECORDED}: the log holds more than one rotation for this request");
    }
    Ok(first)
}

/// The retired key of a rotation, once the log's entry and the grants agree
/// with the request.
fn rotated_key(
    app_root: &Path,
    log: &AuthorityLog,
    entry: &Entry,
    request: &SignedRequest,
) -> Result<PublicKey> {
    let body = entry
        .body
        .as_ref()
        .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation's entry is no longer held"))?;
    let retired = text(&body.act, "retired")
        .and_then(|value| value.strip_prefix("fp:"))
        .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation names no retired key"))?;
    let key = text(&body.act, "retired_public_key")
        .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation holds no retired key"))
        .and_then(|value| {
            PublicKey::parse(value).map_err(|error| {
                anyhow!("{ROTATION_UNRECORDED}: the retired key does not read: {error}")
            })
        })?;
    if ryeos_engine::trust::compute_fingerprint(&key) != retired
        || request.body.signer_fingerprint != retired
    {
        bail!("{ROTATION_UNRECORDED}: the retired key is not the one that signed the request");
    }
    let retired_digest = text(&body.act, "retired_grant_digest")
        .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation names no retired grant"))?;
    match log.grant_position(retired_digest)? {
        Some((seq, _)) if seq < entry.envelope.seq => {}
        _ => bail!(
            "{ROTATION_UNRECORDED}: the retired grant was not a logged holder before the rotation"
        ),
    }
    let issued = text(&body.act, "issued")
        .and_then(|value| value.strip_prefix("fp:"))
        .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation names no issued key"))?;
    let current = load_grant(app_root, issued)?.ok_or_else(|| {
        anyhow!("{SIGNER_UNRECORDED}: the grant the rotation issued to {issued} is gone")
    })?;
    let after = body.after.as_deref();
    if after != Some(current.source_file_hash.as_str()) {
        match log.grant_position(&current.source_file_hash)? {
            Some((seq, _)) if seq >= entry.envelope.seq => {}
            _ => bail!(
                "{GRANT_UNRECORDED}: the grant now held by {issued} is not one the log holds \
                 after the rotation"
            ),
        }
    }
    Ok(key)
}

#[cfg(test)]
#[path = "root_judgement_tests.rs"]
mod tests;
