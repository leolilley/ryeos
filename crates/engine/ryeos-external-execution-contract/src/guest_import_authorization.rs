//! Controller-authorized, provider-neutral guest import intent.
//!
//! The uploaded package is not an authority source. The placing controller
//! names its own public key inside the occurrence assignment it signs and
//! delivers through the launch it controls. A guest importer verifies the
//! assignment under that key, then the import authorization against the
//! delegated owner key before creating its one-shot owner. The guest runtime
//! product itself carries no trust root, so one product serves any controller.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::staging_package::{GuestImportContext, GuestImportTicket};
use crate::{ExternalGuestInputProjection, canonical_json};
use lillux::crypto::{PublicKey, Signature};

pub const GUEST_IMPORT_AUTHORIZATION_SCHEMA: u32 = 1;
pub const GUEST_OCCURRENCE_ASSIGNMENT_SCHEMA: u32 = 2;
pub const MAX_GUEST_OCCURRENCE_ASSIGNMENT_BYTES: usize = 4 * 1024;
pub const MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES: usize =
    MAX_GUEST_OCCURRENCE_ASSIGNMENT_BYTES + 256;
pub const MAX_GUEST_IMPORT_AUTHORIZATION_BYTES: usize = 256 * 1024;
const SIGNATURE_DOMAIN: &[u8] = b"ryeos.external-guest-import-authorization.v1\0";
const ASSIGNMENT_SIGNATURE_DOMAIN: &[u8] = b"ryeos.external-guest-occurrence-assignment.v2\0";

/// Independent placement coordinates held by the guest's trusted runtime.
/// Constructing this from the ticket, upload, or signed document itself would
/// make the comparison below circular and is forbidden at the ingress edge.
pub struct GuestOccurrenceAssignment<'a> {
    pub placement_thread_id: &'a str,
    pub admitted_capsule_hash: &'a str,
    pub base_snapshot_hash: &'a str,
    pub execution_binding_hash: &'a str,
    pub allocation_request_digest: &'a str,
    pub occurrence_id: &'a str,
    pub activation_request_digest: &'a str,
    pub supervisor_runtime_hash: &'a str,
    pub guest_runtime_manifest_hash: &'a str,
    pub attachment_deadline_ms: i64,
}

/// Wire form for an occurrence assignment delivered separately from the
/// uploaded package. Parsing it does not establish origin: the enclosing
/// signature must verify under `controller_public_key_hex` before this
/// assignment delegates the temporary owner key. The key rides the same
/// launch channel the controller already owns, so naming it here grants no
/// authority beyond what setting the launch command already holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestOccurrenceAssignmentDocument {
    pub schema: u32,
    pub placement_thread_id: String,
    pub admitted_capsule_hash: String,
    pub base_snapshot_hash: String,
    pub execution_binding_hash: String,
    pub allocation_request_digest: String,
    pub occurrence_id: String,
    pub activation_request_digest: String,
    pub supervisor_runtime_hash: String,
    pub guest_runtime_manifest_hash: String,
    /// Per-occurrence channel owner delegated by the signing controller.
    /// Never take this key from the uploaded package.
    pub owner_public_key_hex: String,
    /// Ed25519 public key of the controller that signs this assignment.
    pub controller_public_key_hex: String,
    pub attachment_deadline_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGuestOccurrenceAssignment {
    pub assignment: GuestOccurrenceAssignmentDocument,
    pub signature_hex: String,
}

impl GuestOccurrenceAssignmentDocument {
    pub fn borrowed(&self) -> GuestOccurrenceAssignment<'_> {
        GuestOccurrenceAssignment {
            placement_thread_id: &self.placement_thread_id,
            admitted_capsule_hash: &self.admitted_capsule_hash,
            base_snapshot_hash: &self.base_snapshot_hash,
            execution_binding_hash: &self.execution_binding_hash,
            allocation_request_digest: &self.allocation_request_digest,
            occurrence_id: &self.occurrence_id,
            activation_request_digest: &self.activation_request_digest,
            supervisor_runtime_hash: &self.supervisor_runtime_hash,
            guest_runtime_manifest_hash: &self.guest_runtime_manifest_hash,
            attachment_deadline_ms: self.attachment_deadline_ms,
        }
    }

    /// Structural bound only; no claim of trusted provenance or admission.
    pub fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.schema == GUEST_OCCURRENCE_ASSIGNMENT_SCHEMA
                && !self.placement_thread_id.is_empty()
                && self.placement_thread_id.len() <= 512
                && !self.occurrence_id.is_empty()
                && self.occurrence_id.len() <= 128
                && self.attachment_deadline_ms > 0,
            "guest occurrence assignment has invalid coordinates"
        );
        for digest in [
            &self.admitted_capsule_hash,
            &self.base_snapshot_hash,
            &self.execution_binding_hash,
            &self.allocation_request_digest,
            &self.activation_request_digest,
            &self.supervisor_runtime_hash,
            &self.guest_runtime_manifest_hash,
            &self.owner_public_key_hex,
            &self.controller_public_key_hex,
        ] {
            ensure!(
                canonical_digest(digest),
                "guest occurrence assignment has invalid digest"
            );
        }
        self.controller_key()?;
        ensure!(
            canonical_json(self)?.len() <= MAX_GUEST_OCCURRENCE_ASSIGNMENT_BYTES,
            "guest occurrence assignment exceeds byte bound"
        );
        Ok(())
    }

    /// The controller key this assignment names, refused when it is not a
    /// usable Ed25519 point.
    pub fn controller_key(&self) -> Result<PublicKey> {
        let bytes: [u8; 32] = hex::decode(&self.controller_public_key_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("guest assignment controller key changed length"))?;
        let key = PublicKey::from_raw(lillux::crypto::KeyAlgorithm::Ed25519, &bytes).map_err(
            |error| anyhow::anyhow!("guest assignment controller key is refused: {error}"),
        )?;
        Ok(key)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        let document = canonical_json(self)?;
        let mut bytes = Vec::with_capacity(ASSIGNMENT_SIGNATURE_DOMAIN.len() + document.len());
        bytes.extend_from_slice(ASSIGNMENT_SIGNATURE_DOMAIN);
        bytes.extend_from_slice(&document);
        Ok(bytes)
    }
}

impl SignedGuestOccurrenceAssignment {
    pub fn validate_shape(&self) -> Result<()> {
        self.assignment.validate_shape()?;
        ensure!(
            self.signature_hex.len() == 128
                && self
                    .signature_hex
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                && canonical_json(self)?.len() <= MAX_SIGNED_GUEST_OCCURRENCE_ASSIGNMENT_BYTES,
            "signed guest occurrence assignment has invalid shape"
        );
        Ok(())
    }

    /// Verify the enclosing signature under the controller key the assignment
    /// itself names and return that key. A caller that knows which controller
    /// should have signed compares the returned key with its own.
    pub fn verify_controller_signature(&self) -> Result<PublicKey> {
        self.validate_shape()?;
        let controller = self.assignment.controller_key()?;
        let signature: [u8; 64] = hex::decode(&self.signature_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("guest assignment signature changed length"))?;
        controller
            .verify(
                &self.assignment.signing_bytes()?,
                &lillux::crypto::KeySignature::from_bytes(&signature)?,
            )
            .map_err(|_| {
                anyhow::anyhow!("guest assignment was not signed by the controller it names")
            })?;
        Ok(controller)
    }
}

#[cfg(test)]
mod assignment_tests {
    use super::*;
    use serde_json::json;

    fn document() -> GuestOccurrenceAssignmentDocument {
        GuestOccurrenceAssignmentDocument {
            schema: GUEST_OCCURRENCE_ASSIGNMENT_SCHEMA,
            placement_thread_id: "T-placement".into(),
            admitted_capsule_hash: "a".repeat(64),
            base_snapshot_hash: "b".repeat(64),
            execution_binding_hash: "c".repeat(64),
            allocation_request_digest: "d".repeat(64),
            occurrence_id: "sbx-occurrence".into(),
            activation_request_digest: "e".repeat(64),
            supervisor_runtime_hash: "f".repeat(64),
            guest_runtime_manifest_hash: "1".repeat(64),
            owner_public_key_hex: "2".repeat(64),
            controller_public_key_hex: hex::encode(
                lillux::crypto::Ed25519SigningKey::from_seed(&[43; 32])
                    .public_key()
                    .raw_bytes(),
            ),
            attachment_deadline_ms: 1_800_000_000_000,
        }
    }

    #[test]
    fn assignment_wire_is_bounded_and_borrows_exact_coordinates() {
        let source = document();
        source.validate_shape().unwrap();
        let decoded: GuestOccurrenceAssignmentDocument =
            serde_json::from_slice(&canonical_json(&source).unwrap()).unwrap();
        decoded.validate_shape().unwrap();
        assert_eq!(decoded.borrowed().occurrence_id, source.occurrence_id);
        assert_eq!(
            decoded.borrowed().base_snapshot_hash,
            source.base_snapshot_hash
        );

        let mut wrong_epoch = serde_json::to_value(&source).unwrap();
        wrong_epoch["schema"] = json!(1);
        assert!(
            serde_json::from_value::<GuestOccurrenceAssignmentDocument>(wrong_epoch)
                .unwrap()
                .validate_shape()
                .is_err()
        );
        let mut unknown = serde_json::to_value(&source).unwrap();
        unknown["extra"] = json!(true);
        assert!(serde_json::from_value::<GuestOccurrenceAssignmentDocument>(unknown).is_err());
        let mut malformed = source;
        malformed.guest_runtime_manifest_hash = "A".repeat(64);
        assert!(malformed.validate_shape().is_err());

        let mut missing_owner = serde_json::to_value(document()).unwrap();
        missing_owner
            .as_object_mut()
            .unwrap()
            .remove("owner_public_key_hex");
        assert!(
            serde_json::from_value::<GuestOccurrenceAssignmentDocument>(missing_owner).is_err()
        );
        let mut missing_controller = serde_json::to_value(document()).unwrap();
        missing_controller
            .as_object_mut()
            .unwrap()
            .remove("controller_public_key_hex");
        assert!(
            serde_json::from_value::<GuestOccurrenceAssignmentDocument>(missing_controller)
                .is_err()
        );
        let mut weak_controller = document();
        weak_controller.controller_public_key_hex = "0".repeat(64);
        assert!(weak_controller.validate_shape().is_err());
    }

    #[test]
    fn assignment_signature_verifies_only_under_the_named_controller() {
        use lillux::crypto::{Ed25519SigningKey, Signer as _};
        let controller = Ed25519SigningKey::from_seed(&[43; 32]);
        let source = document();
        let signed = SignedGuestOccurrenceAssignment {
            signature_hex: hex::encode(
                controller.sign(&source.signing_bytes().unwrap()).as_bytes(),
            ),
            assignment: source.clone(),
        };
        assert_eq!(
            signed.verify_controller_signature().unwrap(),
            controller.public_key()
        );
        let other = Ed25519SigningKey::from_seed(&[44; 32]);
        let mut renamed = signed.clone();
        renamed.assignment.controller_public_key_hex = hex::encode(other.public_key().raw_bytes());
        assert!(renamed.verify_controller_signature().is_err());
        let foreign = SignedGuestOccurrenceAssignment {
            signature_hex: hex::encode(other.sign(&source.signing_bytes().unwrap()).as_bytes()),
            assignment: source,
        };
        assert!(foreign.verify_controller_signature().is_err());
    }
}

/// All semantic expectations needed before any package byte is imported.
/// Descriptor numbers in `guest_inputs` are transport coordinates only; the
/// eventual importer rebinds staged content under its own fixed descriptor
/// plan. The nonce distinguishes authorizations but does not by itself fence
/// replay: the occurrence owner must retain this document's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestImportAuthorization {
    pub schema: u32,
    pub placement_thread_id: String,
    pub admitted_capsule_hash: String,
    pub base_snapshot_hash: String,
    pub execution_binding_hash: String,
    pub allocation_request_digest: String,
    pub occurrence_id: String,
    pub activation_request_digest: String,
    pub supervisor_runtime_hash: String,
    pub guest_runtime_manifest_hash: String,
    pub attachment_deadline_ms: i64,
    pub admission_deadline_ms: i64,
    /// How far the guest's wall clock may stand past `admission_deadline_ms`
    /// before the guest refuses a fresh import, copied from the signed
    /// controller transport contract. Absent when that contract declares none,
    /// which leaves the document's bytes as they were before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_skew_ms: Option<u32>,
    pub nonce_sha256: String,
    pub ticket: GuestImportTicket,
    pub guest_inputs: ExternalGuestInputProjection,
}

/// Signature bytes are hex encoded for a strict, bounded JSON wire shape.
/// Key selection and verification belong to a guest runtime with an
/// independently pinned trust anchor, never to this document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGuestImportAuthorization {
    pub authorization: GuestImportAuthorization,
    pub signature_hex: String,
}

fn canonical_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl GuestImportAuthorization {
    pub fn context(&self) -> GuestImportContext<'_> {
        GuestImportContext {
            binding_hash: &self.execution_binding_hash,
            allocation_request_digest: &self.allocation_request_digest,
            occurrence_id: &self.occurrence_id,
            activation_request_digest: &self.activation_request_digest,
        }
    }

    pub fn validate_for_assignment(
        &self,
        assignment: &GuestOccurrenceAssignment<'_>,
    ) -> Result<()> {
        ensure!(
            self.schema == GUEST_IMPORT_AUTHORIZATION_SCHEMA,
            "unsupported guest import authorization schema"
        );
        ensure!(
            !self.placement_thread_id.is_empty()
                && self.placement_thread_id.len() <= 512
                && self.placement_thread_id == assignment.placement_thread_id
                && self.occurrence_id == assignment.occurrence_id,
            "guest import authorization changed assigned placement or occurrence"
        );
        for value in [
            &self.admitted_capsule_hash,
            &self.base_snapshot_hash,
            &self.execution_binding_hash,
            &self.allocation_request_digest,
            &self.activation_request_digest,
            &self.supervisor_runtime_hash,
            &self.guest_runtime_manifest_hash,
            &self.nonce_sha256,
        ] {
            ensure!(
                canonical_digest(value),
                "guest import authorization has invalid digest"
            );
        }
        ensure!(
            self.admitted_capsule_hash == assignment.admitted_capsule_hash
                && self.base_snapshot_hash == assignment.base_snapshot_hash
                && self.execution_binding_hash == assignment.execution_binding_hash
                && self.allocation_request_digest == assignment.allocation_request_digest
                && self.activation_request_digest == assignment.activation_request_digest
                && self.supervisor_runtime_hash == assignment.supervisor_runtime_hash
                && self.guest_runtime_manifest_hash == assignment.guest_runtime_manifest_hash,
            "guest import authorization differs from protected occurrence assignment"
        );
        ensure!(
            self.attachment_deadline_ms == assignment.attachment_deadline_ms
                && self.admission_deadline_ms > 0
                && self.admission_deadline_ms <= self.attachment_deadline_ms,
            "guest import admission deadline exceeds attachment"
        );
        crate::clock_skew::validate_declared_max_clock_skew_ms(self.max_clock_skew_ms)?;
        self.guest_inputs.validate()?;
        ensure!(
            self.guest_inputs.base_snapshot.snapshot_hash == self.base_snapshot_hash,
            "guest import base snapshot differs from protected projection"
        );
        self.ticket
            .staging_expected(&self.context(), &self.guest_inputs)?;
        ensure!(
            canonical_json(self)?.len() <= MAX_GUEST_IMPORT_AUTHORIZATION_BYTES,
            "guest import authorization exceeds byte bound"
        );
        Ok(())
    }

    /// Fresh import is forbidden after this signed deadline, judged on the
    /// clock of the node that wrote it. Recovery may still verify the
    /// signature and exact assignment after it has elapsed.
    pub fn require_fresh_admission_at(&self, now_ms: i64) -> Result<()> {
        ensure!(
            now_ms > 0 && self.admission_deadline_ms > now_ms,
            "guest import admission deadline has elapsed"
        );
        Ok(())
    }

    /// The same freshness judged by a guest whose wall clock may disagree with
    /// the controller's by up to the declared tolerance.
    pub fn require_fresh_admission_on_guest(
        &self,
        guest_now_ms: i64,
        guest_clock_trust: &dyn std::fmt::Display,
    ) -> Result<()> {
        crate::clock_skew::require_fresh_before(
            "guest import admission deadline",
            self.admission_deadline_ms,
            guest_now_ms,
            crate::clock_skew::effective_max_clock_skew_ms(self.max_clock_skew_ms),
            guest_clock_trust,
        )
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let document = canonical_json(self)?;
        ensure!(
            document.len() <= MAX_GUEST_IMPORT_AUTHORIZATION_BYTES,
            "guest import authorization exceeds byte bound"
        );
        let mut bytes = Vec::with_capacity(SIGNATURE_DOMAIN.len() + document.len());
        bytes.extend_from_slice(SIGNATURE_DOMAIN);
        bytes.extend_from_slice(&document);
        Ok(bytes)
    }

    pub fn identity_digest(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(self.signing_bytes()?)))
    }
}

impl SignedGuestImportAuthorization {
    pub fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.signature_hex.len() == 128
                && self
                    .signature_hex
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "guest import authorization signature is not canonical hex"
        );
        ensure!(
            canonical_json(self)?.len() <= MAX_GUEST_IMPORT_AUTHORIZATION_BYTES + 256,
            "signed guest import authorization exceeds byte bound"
        );
        Ok(())
    }
}
