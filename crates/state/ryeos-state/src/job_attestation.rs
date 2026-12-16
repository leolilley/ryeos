//! A launched thread's attestation: the node's signed statement of who
//! launched the thread, on which backend, under which policy generation, with
//! which admitted launch capsule.
//!
//! The node signs one [`Attestation`] per launched thread in the commit that
//! attaches the thread's admitted launch capsule hash. Its subject is that
//! capsule hash, which already binds the exact program, invocation and
//! authority; its evidence names the thread facts a verifier compares with the
//! thread record. A thread born without a launch has no capsule and no
//! attestation.
//!
//! Verification never trusts the store: it checks the signature against a key
//! the verifier holds, and the issuer against a fingerprint the verifier
//! pinned. A key served by the node is matched against the pin, never trusted
//! in its place; with no pin, a verifier proves only that the statement and
//! the record agree with each other.

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::objects::{Attestation, ExecutionLaunchDriver};
use crate::signer::Signer;

/// The claim a job attestation makes.
pub const JOB_ATTESTATION_CLAIM: &str = "ryeos.job.launched";
/// The policy a job attestation is issued under.
pub const JOB_ATTESTATION_POLICY: &str = "ryeos.job.attestation/v1";
/// The payload key of the `job_attested` event that names the attestation.
pub const ATTESTATION_HASH_PAYLOAD_KEY: &str = "attestation_hash";

/// What the node states about a launched thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobEvidence {
    pub thread_id: String,
    pub chain_root_id: String,
    pub item_ref: String,
    /// The launching principal.
    pub requested_by: Option<String>,
    pub backend_kind: ExecutionLaunchDriver,
    pub admitted_launch_capsule_hash: String,
    /// The node policy generation the launch was admitted under.
    pub node_policy_generation_digest: String,
}

impl JobEvidence {
    fn validate(&self) -> anyhow::Result<()> {
        for (name, value) in [
            ("thread_id", &self.thread_id),
            ("chain_root_id", &self.chain_root_id),
            ("item_ref", &self.item_ref),
            (
                "node_policy_generation_digest",
                &self.node_policy_generation_digest,
            ),
        ] {
            if value.is_empty() {
                bail!("job attestation evidence {name} is empty");
            }
        }
        if !is_canonical_hash(&self.admitted_launch_capsule_hash) {
            bail!("job attestation evidence capsule hash is not canonical");
        }
        Ok(())
    }
}

fn is_canonical_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Sign the node's statement about one launched thread.
///
/// The signed bytes are the canonical JSON of the whole attestation, which
/// carries its kind, claim and policy: the same node key signs chain
/// transitions, each over the canonical JSON of its own kind of object, so
/// no transition signature is a signature over an attestation's bytes.
pub fn sign_job_attestation(
    signer: &dyn Signer,
    evidence: &JobEvidence,
    issued_at: String,
) -> anyhow::Result<Attestation> {
    evidence.validate()?;
    let value = serde_json::to_value(evidence).context("encode job attestation evidence")?;
    Attestation::unsigned(
        evidence.admitted_launch_capsule_hash.clone(),
        JOB_ATTESTATION_CLAIM.to_owned(),
        JOB_ATTESTATION_POLICY.to_owned(),
        issued_at,
        None,
        value,
    )
    .sign(signer)
}

/// The thread facts a verifier compares with the statement: read from the
/// thread record and its `thread_created` event, never from the attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecordFacts {
    pub thread_id: String,
    pub chain_root_id: String,
    pub item_ref: String,
    pub requested_by: Option<String>,
    pub backend_kind: Option<ExecutionLaunchDriver>,
    pub admitted_launch_capsule_hash: Option<String>,
    /// The admitted policy generation, when the verifier can read the launch
    /// metadata (the node itself). `None` leaves that field unchecked, and
    /// the report says so.
    pub node_policy_generation_digest: Option<String>,
}

/// How the issuer was judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "fingerprint")]
pub enum IssuerJudgement {
    /// The issuer is the pinned node, and the key verified is its key.
    Pinned(String),
    /// The issuer, or the key, is not the pinned node.
    PinMismatch(String),
    /// No pin: the signature verifies under the key supplied, which proves
    /// only that the statement and the record agree.
    Unpinned(String),
}

/// One verification, check by check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobAttestationReport {
    pub signature: bool,
    pub issuer: IssuerJudgement,
    pub claim_and_policy: bool,
    pub subject_is_capsule: bool,
    /// Evidence fields that differ from the record.
    pub mismatched_fields: Vec<&'static str>,
    /// Evidence fields the verifier could not compare.
    pub unchecked_fields: Vec<&'static str>,
}

impl JobAttestationReport {
    /// Every check passed against a pinned node.
    pub fn verified(&self) -> bool {
        self.consistent() && matches!(self.issuer, IssuerJudgement::Pinned(_))
    }

    /// Every check passed apart from the pin.
    pub fn consistent(&self) -> bool {
        self.signature
            && !matches!(self.issuer, IssuerJudgement::PinMismatch(_))
            && self.claim_and_policy
            && self.subject_is_capsule
            && self.mismatched_fields.is_empty()
    }
}

/// Verify `attestation` for the thread `record` describes, under `key`, with
/// the node fingerprint `pin` when the verifier has one.
pub fn verify_job_attestation(
    attestation: &Attestation,
    key: &lillux::crypto::VerifyingKey,
    pin: Option<&str>,
    record: &JobRecordFacts,
) -> JobAttestationReport {
    let signature = attestation.verify_with_key(key).is_ok();
    let key_fingerprint = lillux::crypto::fingerprint(key);
    let issuer = match pin.map(|pin| pin.strip_prefix("fp:").unwrap_or(pin)) {
        Some(pin) if pin == key_fingerprint && attestation.issuer == format!("fp:{pin}") => {
            IssuerJudgement::Pinned(pin.to_owned())
        }
        Some(pin) => IssuerJudgement::PinMismatch(pin.to_owned()),
        None => IssuerJudgement::Unpinned(key_fingerprint),
    };
    let claim_and_policy =
        attestation.claim == JOB_ATTESTATION_CLAIM && attestation.policy == JOB_ATTESTATION_POLICY;
    let subject_is_capsule =
        record.admitted_launch_capsule_hash.as_deref() == Some(attestation.subject_hash.as_str());
    let mut mismatched_fields = Vec::new();
    let mut unchecked_fields = Vec::new();
    match serde_json::from_value::<JobEvidence>(attestation.evidence.clone()) {
        Ok(evidence) => {
            let mut compare = |name, same: bool| {
                if !same {
                    mismatched_fields.push(name);
                }
            };
            compare("thread_id", evidence.thread_id == record.thread_id);
            compare(
                "chain_root_id",
                evidence.chain_root_id == record.chain_root_id,
            );
            compare("item_ref", evidence.item_ref == record.item_ref);
            compare("requested_by", evidence.requested_by == record.requested_by);
            compare(
                "backend_kind",
                Some(evidence.backend_kind) == record.backend_kind,
            );
            compare(
                "admitted_launch_capsule_hash",
                record.admitted_launch_capsule_hash.as_deref()
                    == Some(evidence.admitted_launch_capsule_hash.as_str())
                    && evidence.admitted_launch_capsule_hash == attestation.subject_hash,
            );
            match &record.node_policy_generation_digest {
                Some(generation) => compare(
                    "node_policy_generation_digest",
                    &evidence.node_policy_generation_digest == generation,
                ),
                None => unchecked_fields.push("node_policy_generation_digest"),
            }
        }
        Err(_) => mismatched_fields.push("evidence"),
    }
    JobAttestationReport {
        signature,
        issuer,
        claim_and_policy,
        subject_is_capsule,
        mismatched_fields,
        unchecked_fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::TestSigner;

    /// A second node key.
    struct OtherSigner {
        key: lillux::crypto::SigningKey,
        fingerprint: String,
    }

    impl OtherSigner {
        fn new() -> Self {
            let key = lillux::crypto::SigningKey::from_bytes(&[9u8; 32]);
            let fingerprint = lillux::sha256_hex(key.verifying_key().as_bytes());
            Self { key, fingerprint }
        }
    }

    impl Signer for OtherSigner {
        fn sign(&self, data: &[u8]) -> Vec<u8> {
            use lillux::crypto::Signer as _;
            self.key.sign(data).to_bytes().to_vec()
        }
        fn fingerprint(&self) -> &str {
            &self.fingerprint
        }
        fn verifying_key(&self) -> lillux::crypto::PublicKey {
            lillux::crypto::PublicKey::from_ed25519(self.key.verifying_key())
                .expect("a verifying key derived from a signing key is a valid public key")
        }
    }

    fn evidence() -> JobEvidence {
        JobEvidence {
            thread_id: "T-1".to_owned(),
            chain_root_id: "T-1".to_owned(),
            item_ref: "directive:test/hello".to_owned(),
            requested_by: Some("fp:aa".to_owned()),
            backend_kind: ExecutionLaunchDriver::ManagedRuntime,
            admitted_launch_capsule_hash: "c".repeat(64),
            node_policy_generation_digest: format!("sha256:{}", "d".repeat(64)),
        }
    }

    fn facts() -> JobRecordFacts {
        let e = evidence();
        JobRecordFacts {
            thread_id: e.thread_id,
            chain_root_id: e.chain_root_id,
            item_ref: e.item_ref,
            requested_by: e.requested_by,
            backend_kind: Some(e.backend_kind),
            admitted_launch_capsule_hash: Some(e.admitted_launch_capsule_hash),
            node_policy_generation_digest: Some(e.node_policy_generation_digest),
        }
    }

    fn signed(signer: &TestSigner) -> Attestation {
        sign_job_attestation(signer, &evidence(), "2026-11-30T00:00:00Z".to_owned()).unwrap()
    }

    fn pin(signer: &dyn Signer) -> String {
        format!("fp:{}", signer.fingerprint())
    }

    #[test]
    fn a_signed_attestation_verifies_against_the_pinned_node() {
        let signer = TestSigner::default();
        let attestation = signed(&signer);
        assert_eq!(attestation.subject_hash, "c".repeat(64));
        assert_eq!(attestation.issuer, pin(&signer));
        let report = verify_job_attestation(
            &attestation,
            &signer.verifying_key(),
            Some(&pin(&signer)),
            &facts(),
        );
        assert!(report.verified(), "{report:?}");
        assert!(report.unchecked_fields.is_empty());
    }

    #[test]
    fn evidence_altered_after_signing_fails_the_signature() {
        let signer = TestSigner::default();
        let mut attestation = signed(&signer);
        attestation.evidence["requested_by"] = serde_json::json!("fp:bb");
        let mut record = facts();
        record.requested_by = Some("fp:bb".to_owned());
        let report = verify_job_attestation(
            &attestation,
            &signer.verifying_key(),
            Some(&pin(&signer)),
            &record,
        );
        assert!(!report.signature);
        assert!(!report.verified());
    }

    #[test]
    fn a_record_altered_after_the_fact_fails_on_the_field_it_changed() {
        let signer = TestSigner::default();
        let attestation = signed(&signer);
        let key = signer.verifying_key();
        let pinned = pin(&signer);

        let mut record = facts();
        record.requested_by = Some("fp:bb".to_owned());
        let report = verify_job_attestation(&attestation, &key, Some(&pinned), &record);
        assert_eq!(report.mismatched_fields, ["requested_by"]);
        assert!(!report.verified());

        let mut record = facts();
        record.backend_kind = Some(ExecutionLaunchDriver::InProcessHandler);
        let report = verify_job_attestation(&attestation, &key, Some(&pinned), &record);
        assert_eq!(report.mismatched_fields, ["backend_kind"]);

        let mut record = facts();
        record.admitted_launch_capsule_hash = Some("e".repeat(64));
        let report = verify_job_attestation(&attestation, &key, Some(&pinned), &record);
        assert!(!report.subject_is_capsule);
        assert_eq!(report.mismatched_fields, ["admitted_launch_capsule_hash"]);
        assert!(!report.verified());
    }

    #[test]
    fn a_wrong_key_fails() {
        let signer = TestSigner::default();
        let other = OtherSigner::new();
        let attestation = signed(&signer);
        let report = verify_job_attestation(
            &attestation,
            &other.verifying_key(),
            Some(&pin(&other)),
            &facts(),
        );
        assert!(!report.signature);
        assert!(matches!(report.issuer, IssuerJudgement::PinMismatch(_)));
        assert!(!report.verified());
    }

    #[test]
    fn a_mismatched_pin_fails_even_when_the_served_key_signed_it() {
        let signer = TestSigner::default();
        let other = OtherSigner::new();
        let attestation = signed(&signer);
        let report = verify_job_attestation(
            &attestation,
            &signer.verifying_key(),
            Some(&pin(&other)),
            &facts(),
        );
        assert!(report.signature);
        assert!(matches!(report.issuer, IssuerJudgement::PinMismatch(_)));
        assert!(!report.consistent());
        assert!(!report.verified());
    }

    #[test]
    fn with_no_pin_the_report_proves_consistency_only() {
        let signer = TestSigner::default();
        let attestation = signed(&signer);
        let report = verify_job_attestation(&attestation, &signer.verifying_key(), None, &facts());
        assert!(report.consistent());
        assert!(!report.verified());
        assert!(matches!(report.issuer, IssuerJudgement::Unpinned(_)));
    }

    #[test]
    fn a_verifier_without_launch_metadata_reports_the_generation_unchecked() {
        let signer = TestSigner::default();
        let attestation = signed(&signer);
        let mut record = facts();
        record.node_policy_generation_digest = None;
        let report = verify_job_attestation(
            &attestation,
            &signer.verifying_key(),
            Some(&pin(&signer)),
            &record,
        );
        assert!(report.verified());
        assert_eq!(report.unchecked_fields, ["node_policy_generation_digest"]);
    }

    #[test]
    fn a_chain_transition_signature_from_the_same_key_is_not_an_attestation_signature() {
        // The node signs a signed ref over the canonical JSON of the ref
        // without its signature; that signature, moved onto the attestation,
        // must not verify.
        let signer = TestSigner::default();
        let attestation = signed(&signer);
        let signed_ref = crate::refs::SignedRef::new(
            "chains/T-1/head".to_owned(),
            "c".repeat(64),
            "2026-11-30T00:00:00Z".to_owned(),
            signer.fingerprint().to_owned(),
        );
        let mut unsigned_ref = serde_json::to_value(&signed_ref).unwrap();
        unsigned_ref.as_object_mut().unwrap().remove("signature");
        let ref_bytes = lillux::canonical_json(&unsigned_ref).unwrap();
        assert_ne!(ref_bytes.as_bytes(), attestation.signing_bytes().unwrap());
        let mut forged = attestation.clone();
        forged.signature = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signer.sign(ref_bytes.as_bytes()),
        );
        assert!(forged.verify_with_key(&signer.verifying_key()).is_err());
        let report = verify_job_attestation(
            &forged,
            &signer.verifying_key(),
            Some(&pin(&signer)),
            &facts(),
        );
        assert!(!report.signature);
        assert!(!report.verified());
    }

    #[test]
    fn evidence_with_an_empty_generation_is_never_signed() {
        let signer = TestSigner::default();
        let mut bad = evidence();
        bad.node_policy_generation_digest.clear();
        assert!(sign_job_attestation(&signer, &bad, "2026-11-30T00:00:00Z".to_owned()).is_err());
    }
}
