//! A key's standing in the trust registry and its authorized-key grants are
//! two ledgers. When the registry stops a key, its grants end in the same
//! operation, so a key that may no longer sign cannot keep acting through a
//! grant until the grant expires.
//!
//! - Revoking a key ends its own grant and every grant it (transitively)
//!   granted: delegation was bounded by the revoked key.
//! - Retiring a key ends its own grant only. Its delegates keep acting: a
//!   retired key signs nothing new, but what it delegated before stays.
//!
//! The grants are revoked before the registry event is written, so a crash
//! between the two leaves a rerun that finds no recorded event and runs the
//! whole effect again; revoking an already revoked grant converges. Revoking
//! a grant never changes the registry: the direction is one way.
//!
//! Nothing is protected. Ending the configured operator's signer standing
//! also ends the operator's grant, and the node then has no admitted
//! operator key until the operator key is rotated or the node is
//! initialised again.

use std::path::Path;

use anyhow::Result;
use ryeos_node_runtime::identity::{
    NodeIdentity, RevokedAuthorizedKey, plan_revocation_cascade, revoke_authorized_key,
};
use serde_json::{Value, json};

/// How the registry stopped the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerStop {
    Retired,
    Revoked,
}

impl SignerStop {
    fn as_str(self) -> &'static str {
        match self {
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }
}

/// What ending a stopped key's grants did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerGrantsEnded {
    pub revoked: Vec<RevokedAuthorizedKey>,
    /// The stopped key was the configured operator: the node has no admitted
    /// operator key until the operator key is rotated or the node is
    /// initialised again.
    pub operator_grant_ended: bool,
}

impl SignerGrantsEnded {
    /// The receipt fields for an offline operation's result.
    pub fn to_receipt(&self) -> Value {
        let revoked: Vec<Value> = self
            .revoked
            .iter()
            .map(|grant| {
                json!({
                    "fingerprint": grant.fingerprint,
                    "grant_digest": grant.grant_digest,
                    "already_revoked": grant.already_revoked,
                    "cascaded_from": grant.cascaded_from,
                })
            })
            .collect();
        let mut receipt = json!({ "grants_revoked": revoked });
        if self.operator_grant_ended {
            receipt["no_admitted_operator"] = json!(
                "the configured operator's grant was revoked with its signer record: no \
                 admitted operator key remains on this node until the operator key is rotated \
                 or the node is initialised again"
            );
        }
        receipt
    }
}

/// End the authorized-key grants of `fingerprint` (64 lowercase hex), which
/// the registry is about to stop as `stop`. Call before writing the registry
/// event. A key with no grant ends nothing; a grant already revoked is
/// skipped, so a rerun converges.
pub fn end_signer_grants(
    auth_dir: &Path,
    node: &NodeIdentity,
    fingerprint: &str,
    stop: SignerStop,
    operator_fingerprint: &str,
    request_digest: &str,
) -> Result<SignerGrantsEnded> {
    let keep_delegates = stop == SignerStop::Retired;
    let planned = plan_revocation_cascade(auth_dir, fingerprint, keep_delegates, &[], node)?;
    let reason = format!(
        "signer {} in the trust registry (request {request_digest})",
        stop.as_str()
    );
    let mut revoked = Vec::new();
    for step in planned {
        if step.grant_digest.is_none() {
            continue;
        }
        let reason = match &step.cascaded_from {
            None => reason.clone(),
            Some(granter) => format!("{reason} (delegate of revoked key {granter})"),
        };
        let mut receipt = revoke_authorized_key(
            auth_dir,
            &step.fingerprint,
            &reason,
            operator_fingerprint,
            node,
        )?;
        receipt.cascaded_from = step.cascaded_from;
        revoked.push(receipt);
    }
    Ok(SignerGrantsEnded {
        operator_grant_ended: fingerprint == operator_fingerprint,
        revoked,
    })
}
