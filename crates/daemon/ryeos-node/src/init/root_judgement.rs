//! Who signed a root completion, judged by the signer's grant and the
//! authority log.
//!
//! A root completion is signed by a key, or by the node under that key's
//! signed request. Boot asks which key that was and trusts it only when the
//! node's own records say the key held a logged grant. It reads nothing the
//! log's retention drops: a trimmed log never stops a node from starting.
//!
//! - a key-signed root: the key comes from the signer's current grant file,
//!   must be the key the root names, and the file now in force must have a
//!   position in the log (a checkpoint keeps the position of every grant in
//!   force);
//! - a root the node signed under a key rotation's request has no grant file
//!   for its signer any more. The root itself records the retired key and
//!   where the log's rotation entry stands, and the position is judged as
//!   every recorded position is, by what the log still holds of it.
//!
//! No signer registry is read: a key the registry once held says nothing here.

use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use lillux::crypto::PublicKey;
use ryeos_node_runtime::act_applier::ROTATE_KIND;
use ryeos_node_runtime::authority_log::{AuthorityLog, Entry};
use ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant;
use serde::{Deserialize, Serialize};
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

/// What a rotation's root records so that boot reads no log body: the
/// retired key, and where in the log the rotation's entry stands with the
/// digest of the grant it issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RotationRecord {
    /// The retired key, `<algorithm>:<base64>`.
    pub retired_public_key: String,
    pub entry_seq: u64,
    pub entry_envelope_hash: String,
    /// The digest of the grant file the rotation's entry issued.
    pub issued_grant_digest: String,
}

/// The record of the rotation the request authorized, read from the log's
/// entry as it was just written.
pub(crate) fn rotation_record(
    app_root: &Path,
    node_key: &PublicKey,
    request_digest: &str,
) -> Result<RotationRecord> {
    let log = AuthorityLog::open_read(app_root, node_key)
        .context("read the authority log for the rotation's record")?;
    let entry = rotation_entry(&log, request_digest)?.ok_or_else(|| {
        anyhow!("{ROTATION_UNRECORDED}: the log holds no rotation for request {request_digest}")
    })?;
    let body = entry
        .body
        .as_ref()
        .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation's entry is no longer held"))?;
    Ok(RotationRecord {
        retired_public_key: text(&body.act, "retired_public_key")
            .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation holds no retired key"))?
            .to_owned(),
        entry_seq: entry.envelope.seq,
        entry_envelope_hash: entry.envelope.hash()?,
        issued_grant_digest: body
            .after
            .clone()
            .ok_or_else(|| anyhow!("{ROTATION_UNRECORDED}: the rotation issued no grant"))?,
    })
}

/// The key that verifies a root completion's signature, or none for a root
/// the node signed alone, which no key stands behind.
pub(crate) fn root_signer(
    app_root: &Path,
    node_key: &PublicKey,
    authority: &Authority,
    request: Option<&SignedRequest>,
    rotation: Option<&RotationRecord>,
    resuming: Option<&str>,
    logged: bool,
) -> Result<Option<PublicKey>> {
    match authority {
        Authority::Node => Ok(None),
        _ => root_signer_key(
            app_root, node_key, authority, request, rotation, resuming, logged,
        )
        .map(Some),
    }
}

/// The key that verifies the signature of a root completion with `authority`
/// and `request`, after every check of the module's judgement. `logged` false
/// waives only that the signer's grant is in the log, for a read whose result
/// is carried into a completion judged afresh. `resuming` is
/// the request of a key rotation that is finishing: a key that rotation
/// retired and whose grant is gone is then judged by the rotation's entry.
fn root_signer_key(
    app_root: &Path,
    node_key: &PublicKey,
    authority: &Authority,
    request: Option<&SignedRequest>,
    rotation: Option<&RotationRecord>,
    resuming: Option<&str>,
    logged: bool,
) -> Result<PublicKey> {
    // A log that is absent holds no entry. A log that is there and does not
    // read is a fault with its own cause, not a finding that the grant is
    // unrecorded.
    let log = match AuthorityLog::open_read(app_root, node_key) {
        Ok(log) => log,
        Err(_)
            if std::fs::symlink_metadata(ryeos_node_runtime::authority_log::authority_log_dir(
                app_root,
            ))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            bail!(
                "{GRANT_UNRECORDED}: the node has no authority log, so it holds no grant of the signer"
            );
        }
        Err(error) => {
            return Err(error).context("read the authority log to judge the completion's root");
        }
    };
    match (authority, rotation) {
        (
            Authority::Key {
                key_fingerprint,
                grant_digest,
            },
            _,
        ) => held_key(
            app_root,
            &log,
            key_fingerprint,
            Some(grant_digest),
            resuming,
            logged,
        ),
        (Authority::NodeUnderRequest { request_digest, .. }, rotation) => {
            let request = request.context(
                "apply_authority_request_missing: the document names an authorizing request and \
                 carries none",
            )?;
            match rotation {
                Some(record) => rotated_key(&log, record, request, request_digest),
                None => held_key(
                    app_root,
                    &log,
                    &request.body.signer_fingerprint,
                    request.body.signer_grant_digest.as_deref(),
                    resuming,
                    logged,
                ),
            }
        }
        (Authority::Node, _) => bail!("the node alone holds no key to verify a root with"),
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

/// A signer's key from its current grant, which the log holds.
fn held_key(
    app_root: &Path,
    log: &AuthorityLog,
    fingerprint: &str,
    named_grant: Option<&str>,
    resuming: Option<&str>,
    logged: bool,
) -> Result<PublicKey> {
    let Some(grant) = load_grant(app_root, fingerprint)? else {
        // A key a rotation retired holds no grant any more. While that
        // rotation is finishing, its own entry stands for the signer.
        if let Some(request_digest) = resuming {
            return retired_by_rotation(log, fingerprint, named_grant, request_digest);
        }
        if log_retired(log, fingerprint) {
            bail!(
                "{SIGNER_UNRECORDED}: a rotation retired the key {fingerprint} that signed this                  node's completion and did not finish sealing; re-run `ryeos node operator \
                 rotate`"
            );
        }
        bail!(
            "{SIGNER_UNRECORDED}: the key {fingerprint} that signed this node's completion holds \
             no grant now, so its signature cannot be checked; re-run `ryeos init` with a key \
             that still holds one"
        );
    };
    if ryeos_engine::trust::compute_fingerprint(&grant.public_key) != fingerprint {
        bail!("{SIGNER_UNRECORDED}: the grant at {fingerprint} holds another key");
    }
    let digest = grant.source_file_hash.as_str();
    if logged && log.grant_position(digest)?.is_none() {
        bail!(
            "{GRANT_UNRECORDED}: the grant {digest} of key {fingerprint} is not in the node's \
             authority log; re-run `ryeos init` and confirm the digest it shows"
        );
    }
    Ok(grant.public_key)
}

/// Whether a rotation the log holds retired the key `fingerprint`.
fn log_retired(log: &AuthorityLog, fingerprint: &str) -> bool {
    log.entries().iter().any(|entry| {
        entry.envelope.kind == ROTATE_KIND
            && entry.body.as_ref().is_some_and(|body| {
                text(&body.act, "retired_public_key")
                    .and_then(|key| PublicKey::parse(key).ok())
                    .is_some_and(|key| {
                        ryeos_engine::trust::compute_fingerprint(&key) == fingerprint
                    })
            })
    })
}

/// The key `fingerprint` that the rotation of `request_digest` retired, for a
/// rotation that died after its old grant moved and before its reseal. The
/// log's entry for this request must still be held, its retired key must hash
/// to `fingerprint`, and, when the root names the grant it was signed under,
/// its retired grant must be that one.
fn retired_by_rotation(
    log: &AuthorityLog,
    fingerprint: &str,
    named_grant: Option<&str>,
    request_digest: &str,
) -> Result<PublicKey> {
    let entry = rotation_entry(log, request_digest)?.ok_or_else(|| {
        anyhow!(
            "{SIGNER_UNRECORDED}: the log holds no rotation for this request; re-run \
             `ryeos node operator rotate`"
        )
    })?;
    let body = entry
        .body
        .as_ref()
        .ok_or_else(|| anyhow!("{SIGNER_UNRECORDED}: the rotation's entry is no longer held"))?;
    let key = text(&body.act, "retired_public_key")
        .ok_or_else(|| anyhow!("{SIGNER_UNRECORDED}: the rotation holds no retired key"))
        .and_then(|text| {
            PublicKey::parse(text)
                .map_err(|error| anyhow!("{SIGNER_UNRECORDED}: the retired key: {error}"))
        })?;
    if ryeos_engine::trust::compute_fingerprint(&key) != fingerprint {
        bail!("{SIGNER_UNRECORDED}: the rotation retired another key than the root names");
    }
    if named_grant.is_some_and(|grant| text(&body.act, "retired_grant_digest") != Some(grant)) {
        bail!("{SIGNER_UNRECORDED}: the rotation retired another grant than the root names");
    }
    Ok(key)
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

/// The retired key of a rotation, once the position the root records holds
/// in the log. While the entry's body is held it must also be the rotation
/// the request authorized.
fn rotated_key(
    log: &AuthorityLog,
    record: &RotationRecord,
    request: &SignedRequest,
    request_digest: &str,
) -> Result<PublicKey> {
    let key = PublicKey::parse(&record.retired_public_key).map_err(|error| {
        anyhow!("{ROTATION_UNRECORDED}: the retired key does not read: {error}")
    })?;
    if ryeos_engine::trust::compute_fingerprint(&key) != request.body.signer_fingerprint {
        bail!("{ROTATION_UNRECORDED}: the retired key is not the one that signed the request");
    }
    log.position_holds(
        record.entry_seq,
        &record.entry_envelope_hash,
        &record.issued_grant_digest,
    )
    .map_err(|refusal| {
        anyhow!(
            "{ROTATION_UNRECORDED}: the rotation's entry is not where the root records it: \
             {refusal}"
        )
    })?;
    let held = log
        .entries()
        .iter()
        .find(|entry| entry.envelope.seq == record.entry_seq);
    if let Some(body) = held.and_then(|entry| entry.body.as_ref()) {
        let entry = held.expect("the body belongs to an entry");
        if entry.envelope.kind != ROTATE_KIND
            || text(&body.act, "authorized_by") != Some(request_digest)
        {
            bail!("{ROTATION_UNRECORDED}: the entry is not the rotation the request authorized");
        }
    }
    Ok(key)
}

#[cfg(test)]
#[path = "root_judgement_tests.rs"]
mod tests;
