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
//! - A self-enrolled key whose owner moves loses its enrolled grant: the grant
//!   was written because the key's owner was a listed principal, so when the
//!   owner the registry now gives the key differs from the one recorded on the
//!   grant (a pin, unpin or re-pin moved it), the grant
//!   ends in the same step ([`end_moved_enrolments`]). Its delegates, if it
//!   had any, keep acting.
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
    /// The key still stands, but the owner the registry gives it is no longer
    /// the one its enrolled grant was written for.
    OwnerMoved,
}

impl SignerStop {
    fn as_str(self) -> &'static str {
        match self {
            Self::Retired => "retired",
            Self::Revoked => "revoked",
            Self::OwnerMoved => "owner moved",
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
    let keep_delegates = stop != SignerStop::Revoked;
    let planned = plan_revocation_cascade(auth_dir, fingerprint, keep_delegates, &[], node)?;
    let reason = match stop {
        SignerStop::OwnerMoved => format!(
            "the owner of this enrolled key moved from the owner its grant records \
             (request {request_digest})"
        ),
        SignerStop::Retired | SignerStop::Revoked => format!(
            "signer {} in the trust registry (request {request_digest})",
            stop.as_str()
        ),
    };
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

/// End the enrolled grant of every self-enrolled key whose owner is no longer
/// the one the grant records. Call after a pin, unpin or re-pin
/// is written: the owner graph is read fresh from `app_root`, so it sees the
/// change. A key that still resolves to its recorded owner keeps its grant. A
/// key that resolves to no owner (retired, revoked, in conflict) or to another
/// principal loses it. Grants that are not enrolled grants, and grants already
/// ended, are untouched, so a rerun converges.
pub fn end_moved_enrolments(
    app_root: &Path,
    auth_dir: &Path,
    node: &NodeIdentity,
    operator_fingerprint: &str,
    request_digest: &str,
) -> Result<SignerGrantsEnded> {
    use ryeos_node_runtime::identity::{GrantFileState, inspect_authorized_keys};
    use ryeos_node_runtime::node_policy::sections::self_enrolment::EnrolmentEvidence;

    let mut combined = SignerGrantsEnded {
        revoked: Vec::new(),
        operator_grant_ended: false,
    };
    let enrolled: Vec<(String, String)> = inspect_authorized_keys(auth_dir, node)?
        .into_iter()
        .filter_map(|inspection| match inspection.state {
            GrantFileState::Current(grant) => EnrolmentEvidence::parse(grant.evidence())
                .map(|evidence| (grant.fingerprint.clone(), evidence.owner)),
            _ => None,
        })
        .collect();
    if enrolled.is_empty() {
        return Ok(combined);
    }
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
    for (fingerprint, recorded_owner) in enrolled {
        let still_owned = trust
            .owner_for(&fingerprint)
            .is_ok_and(|owner| owner.principal.to_string() == recorded_owner);
        if still_owned {
            continue;
        }
        let ended = end_signer_grants(
            auth_dir,
            node,
            &fingerprint,
            SignerStop::OwnerMoved,
            operator_fingerprint,
            request_digest,
        )?;
        combined.revoked.extend(ended.revoked);
        combined.operator_grant_ended |= ended.operator_grant_ended;
    }
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_node_runtime::identity::{
        AuthorizedBy, GrantExpiry, GrantTerms, create_authorized_key_toml,
        load_verified_authorized_key,
    };
    use ryeos_node_runtime::node_policy::sections::self_enrolment::EnrolmentEvidence;

    fn key(byte: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[byte; 32])
    }

    fn fp(key: &Ed25519SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.public_key())
    }

    struct Rig {
        app_root: tempfile::TempDir,
        node: NodeIdentity,
        auth_dir: std::path::PathBuf,
    }

    fn rig() -> Rig {
        let app_root = tempfile::TempDir::new().unwrap();
        let node = NodeIdentity::create(&app_root.path().join("node.key")).unwrap();
        let identity_path = ryeos_engine::trust::node_public_identity_path(app_root.path());
        std::fs::create_dir_all(identity_path.parent().unwrap()).unwrap();
        node.write_public_identity(&identity_path).unwrap();
        let auth_dir = app_root.path().join("auth");
        Rig {
            app_root,
            node,
            auth_dir,
        }
    }

    fn write_grant(
        rig: &Rig,
        subject: &Ed25519SigningKey,
        issued: ryeos_node_runtime::identity::Issuance,
    ) {
        create_authorized_key_toml(
            &rig.auth_dir,
            &fp(subject),
            &base64::engine::general_purpose::STANDARD.encode(subject.public_key().raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "fixture",
                &["ryeos.execute.service.vault/list".to_owned()],
            ),
            "2026-01-01T00:00:00Z",
            &GrantTerms {
                expires_at: GrantExpiry::At(4_102_444_800),
                authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
                issued,
            },
            rig.node.signing_key(),
        )
        .unwrap();
    }

    /// An enrolment's grant as the node writes it: the owner is the issuer,
    /// and the grant that bounded it stands behind `bound_by`.
    fn enrolled(evidence: &EnrolmentEvidence) -> ryeos_node_runtime::identity::Issuance {
        ryeos_node_runtime::identity::Issuance::enrolled(
            evidence.owner.parse().expect("the owner is a principal id"),
            &evidence.bound_by,
            evidence.to_granted_by(),
        )
    }

    fn holds_a_grant(rig: &Rig, subject: &Ed25519SigningKey) -> bool {
        matches!(
            load_verified_authorized_key(&fp(subject), &rig.auth_dir, &rig.node),
            Ok(Some(_))
        )
    }

    fn end_moved(rig: &Rig, operator: &Ed25519SigningKey) -> SignerGrantsEnded {
        end_moved_enrolments(
            rig.app_root.path(),
            &rig.auth_dir,
            &rig.node,
            &fp(operator),
            &"c".repeat(64),
        )
        .unwrap()
    }

    /// Pin the operator's principal record: an inception, an `add_key` event
    /// for `added`, and a `retire_key` event for it when `retired`.
    fn pin_record(
        rig: &Rig,
        operator: &Ed25519SigningKey,
        added: &Ed25519SigningKey,
        retired: bool,
    ) {
        use ryeos_engine::trust::PrincipalEventKind;
        let mut events = vec![(PrincipalEventKind::AddKey, operator, added)];
        if retired {
            events.push((PrincipalEventKind::RetireKey, operator, added));
        }
        let record = ryeos_engine::trust::principal_record_for_tests(operator, &events);
        ryeos_engine::trust::write_principal_pin(
            rig.app_root.path(),
            rig.node.signing_key(),
            &record,
            &"aa".repeat(32),
        )
        .unwrap();
    }

    #[test]
    fn self_enrol_grant_is_kept_while_the_owner_holds_and_ends_when_the_key_is_retired() {
        let rig = rig();
        let (operator, enrolled, bystander) = (key(1), key(2), key(3));
        pin_record(&rig, &operator, &enrolled, false);
        let trust =
            ryeos_engine::trust::TrustStore::load_node_registry(rig.app_root.path()).unwrap();
        let owner = trust
            .owner_for(&fp(&operator))
            .unwrap()
            .principal
            .to_string();
        let resolved = trust.owner_for(&fp(&enrolled)).unwrap();
        assert_eq!(resolved.principal.to_string(), owner);
        let evidence = EnrolmentEvidence {
            owner: owner.clone(),
            policy_generation: "d".repeat(64),
            via: serde_json::to_string(&resolved.via).unwrap(),
            bound_by: "c".repeat(64),
        };
        write_grant(&rig, &enrolled, self::enrolled(&evidence));
        // A grant that is not an enrolled one is never judged by this rule.
        write_grant(
            &rig,
            &bystander,
            ryeos_node_runtime::identity::Issuance::for_tests(&format!("fp:{}", fp(&operator))),
        );

        let ended = end_moved(&rig, &operator);
        assert!(ended.revoked.is_empty(), "the owner has not moved");
        assert!(holds_a_grant(&rig, &enrolled));

        // Re-pinning the record with the key retired moves its owner.
        pin_record(&rig, &operator, &enrolled, true);
        let ended = end_moved(&rig, &operator);
        assert_eq!(ended.revoked.len(), 1);
        assert_eq!(ended.revoked[0].fingerprint, fp(&enrolled));
        assert!(
            !holds_a_grant(&rig, &enrolled),
            "an enrolled key whose owner moved holds no grant"
        );
        assert!(holds_a_grant(&rig, &bystander));

        let rerun = end_moved(&rig, &operator);
        assert!(rerun.revoked.is_empty(), "a rerun converges");
    }

    #[test]
    fn self_enrol_grant_recorded_for_another_owner_ends_at_once() {
        let rig = rig();
        let (operator, enrolled) = (key(1), key(2));
        let evidence = EnrolmentEvidence {
            owner: format!("pid:v1:{}", "f".repeat(64)),
            policy_generation: "d".repeat(64),
            via: "solo".to_owned(),
            bound_by: "c".repeat(64),
        };
        write_grant(&rig, &enrolled, self::enrolled(&evidence));
        // The key resolves to its own solo principal, not the recorded one.
        let ended = end_moved(&rig, &operator);
        assert_eq!(ended.revoked.len(), 1);
        assert!(!holds_a_grant(&rig, &enrolled));
    }
}
