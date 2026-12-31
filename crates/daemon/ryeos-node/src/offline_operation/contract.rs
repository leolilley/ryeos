//! Schemas of the signed offline-operation request, the node-signed receipt
//! and the node-signed refusal, with the digests and bounds that go with them.
//!
//! A request is a canonical JSON body signed with Ed25519, in the same family
//! as the capacity re-issuance and re-anchor documents: the document is
//! `{ "body": …, "signature": "ed25519:<base64>" }` and the signature covers
//! the canonical JSON of `body`. A request's digest is the SHA-256 of that
//! canonical body, so re-encoding the document cannot change its identity.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const REQUEST_SCHEMA: &str = "ryeos/offline-operation-request/v1";
pub const RECEIPT_SCHEMA: &str = "ryeos/offline-operation-receipt/v1";
pub const REFUSAL_SCHEMA: &str = "ryeos/offline-operation-refusal/v1";
pub const CHECKPOINT_SCHEMA: &str = "ryeos/offline-operation-ledger-checkpoint/v1";

/// A request document larger than this is refused unread.
pub const MAX_REQUEST_BYTES: u64 = 64 * 1024;
/// A receipt embeds its request, so it is bounded a little above one.
pub const MAX_RECEIPT_BYTES: u64 = 192 * 1024;
/// How far ahead of this node's clock a request's `issued_at` may be before
/// it counts as being from the future. Signers and nodes are different hosts.
pub const CLOCK_SKEW_ALLOWANCE_SECS: u64 = 2 * 60;
/// Most arguments bytes a request may carry; the request bound already caps
/// the whole document, this keeps one field from using all of it.
pub const MAX_ARGUMENT_BYTES: usize = 32 * 1024;

/// Whether `value` is a lowercase hexadecimal SHA-256 digest.
pub fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The ledger head of a node with no receipts. Binding the node's fingerprint
/// makes a head signed for one node meaningless on another.
pub fn genesis_ledger_head(node_fingerprint: &str) -> String {
    lillux::sha256_hex(
        format!("ryeos/offline-operation-ledger-genesis/v1:{node_fingerprint}").as_bytes(),
    )
}

/// The canonical JSON bytes a signature covers.
pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(lillux::canonical_json(&serde_json::to_value(value)?)?.into_bytes())
}

pub fn digest_of<T: Serialize>(value: &T) -> Result<String> {
    Ok(lillux::sha256_hex(&canonical_bytes(value)?))
}

pub fn encode_signature(signature: &lillux::crypto::KeySignature) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
    )
}

pub fn decode_signature(encoded: &str) -> Result<lillux::crypto::KeySignature> {
    lillux::crypto::TaggedSignature::parse_ed25519(encoded)
        .context("signature is not `ed25519:<base64>` of an Ed25519 signature")
}

/// An instant in the one encoding Lillux emits, `YYYY-MM-DDTHH:MM:SSZ`.
/// Anything else (offsets, fractions, other spellings) is not an instant of
/// this schema; instants compare by their seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalInstant(u64);

impl CanonicalInstant {
    pub fn parse(field: &str, value: &str) -> Result<Self> {
        lillux::time::unix_secs_from_iso8601(value)
            .map(Self)
            .with_context(|| format!("`{field}` is not a canonical UTC instant"))
    }

    pub fn from_unix_secs(secs: u64) -> Self {
        Self(secs)
    }

    pub fn unix_secs(self) -> u64 {
        self.0
    }

    pub fn encode(self) -> String {
        lillux::time::iso8601_from_unix_secs(self.0)
    }
}

/// The refusal code of a request that names no grant digest.
pub const GRANT_MISSING: &str = "offline_request_grant_missing";

/// The body of a request: everything the signer commits to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBody {
    pub schema: String,
    /// The node this request is for.
    pub node_fingerprint: String,
    pub signer_fingerprint: String,
    /// Digest of the signer's grant file as it stood at signing time. Every
    /// request names it; the field is optional on the wire only so a request
    /// signed without one is refused with `offline_request_grant_missing`.
    pub signer_grant_digest: Option<String>,
    /// The origin site the signer's grant is bound to. Present only for a
    /// request signed for delivery from outside the node's own machine.
    pub signer_origin_site_id: Option<String>,
    pub operation: String,
    pub arguments: Value,
    /// Digest of each input slot's bytes.
    pub inputs: BTreeMap<String, String>,
    /// Digests of what the operation must produce; the handler refuses
    /// before committing when its result differs.
    pub expected_result: BTreeMap<String, String>,
    /// The node facts this request was signed against. `init_completion` and
    /// `ledger_head` are always present.
    pub precondition: BTreeMap<String, String>,
    pub issued_at: String,
    pub not_after: String,
}

impl RequestBody {
    /// Structural checks that need no knowledge of the node.
    pub fn validate_shape(&self) -> Result<()> {
        ensure!(
            self.schema == REQUEST_SCHEMA,
            "request schema is not {REQUEST_SCHEMA}"
        );
        ensure!(
            is_digest(&self.node_fingerprint) && is_digest(&self.signer_fingerprint),
            "request fingerprints are not SHA-256 digests"
        );
        let Some(digest) = &self.signer_grant_digest else {
            bail!(
                "{GRANT_MISSING}: the request names no grant digest; every request names the \
                 grant its signer holds on the node. Read the signer's grant with `ryeos node \
                 offline-operation facts --json` and sign the request again with this build"
            );
        };
        ensure!(is_digest(digest), "signer grant digest is not a digest");
        if let Some(site) = &self.signer_origin_site_id {
            ryeos_node_runtime::identity::validate_canonical_site_id(site)
                .context("signer origin site id is not canonical")?;
        }
        ensure!(
            self.arguments.is_object(),
            "request arguments are not an object"
        );
        ensure!(
            serde_json::to_vec(&self.arguments)?.len() <= MAX_ARGUMENT_BYTES,
            "request arguments exceed {MAX_ARGUMENT_BYTES} bytes"
        );
        for (slot, digest) in &self.inputs {
            ensure!(is_token(slot), "input slot `{slot}` is not a plain name");
            ensure!(is_digest(digest), "input `{slot}` digest is not a digest");
        }
        for (fact, digest) in self.expected_result.iter().chain(&self.precondition) {
            ensure!(is_token(fact), "fact `{fact}` is not a plain name");
            ensure!(
                is_digest(digest) || is_fact_marker(digest),
                "fact `{fact}` is neither a digest nor a recognised marker"
            );
        }
        Ok(())
    }

    pub fn issued_at(&self) -> Result<CanonicalInstant> {
        CanonicalInstant::parse("issued_at", &self.issued_at)
    }

    pub fn not_after(&self) -> Result<CanonicalInstant> {
        CanonicalInstant::parse("not_after", &self.not_after)
    }

    /// The lifetime window must be positive and within `max_secs`, the node's
    /// recorded maximum.
    pub fn validate_lifetime(&self, max_secs: u64) -> Result<()> {
        let issued = self.issued_at()?;
        let not_after = self.not_after()?;
        ensure!(not_after > issued, "`not_after` is not after `issued_at`");
        ensure!(
            not_after.unix_secs() - issued.unix_secs() <= max_secs,
            "request lifetime exceeds {max_secs} seconds"
        );
        Ok(())
    }
}

/// A fact value that is not a digest: the thing it measures is not there, or
/// could not be read.
pub const FACT_ABSENT: &str = "absent";
pub const FACT_UNREADABLE: &str = "unreadable";

fn is_fact_marker(value: &str) -> bool {
    value == FACT_ABSENT || value == FACT_UNREADABLE
}

/// Slot and fact names: short lowercase words.
pub fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    pub body: RequestBody,
    pub signature: String,
}

impl SignedRequest {
    pub fn sign(body: RequestBody, key: &Ed25519SigningKey) -> Result<Self> {
        let signature = key.sign(&canonical_bytes(&body)?);
        Ok(Self {
            body,
            signature: encode_signature(&signature),
        })
    }

    /// The request's identity: the digest of its canonical body.
    pub fn digest(&self) -> Result<String> {
        digest_of(&self.body)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        ensure!(
            u64::try_from(bytes.len())? <= MAX_REQUEST_BYTES,
            "request document exceeds {MAX_REQUEST_BYTES} bytes"
        );
        Ok(bytes)
    }

    /// Parse request bytes already read within the bound.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            u64::try_from(bytes.len())? <= MAX_REQUEST_BYTES,
            "request document exceeds {MAX_REQUEST_BYTES} bytes"
        );
        let request: Self =
            serde_json::from_slice(bytes).context("request document is not a signed request")?;
        request.body.validate_shape()?;
        Ok(request)
    }

    pub fn verify_signature(&self, key: &PublicKey) -> Result<()> {
        key.verify(
            &canonical_bytes(&self.body)?,
            &decode_signature(&self.signature)?,
        )
        .context("request signature does not verify")
    }
}

/// One applied operation, recorded in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBody {
    pub schema: String,
    /// Position in the chain, from 1.
    pub sequence: u64,
    /// Digest of the previous receipt's body, or the genesis head.
    pub previous: String,
    pub node_fingerprint: String,
    pub request_digest: String,
    /// The signed request, so the receipt carries the proof of authority it
    /// was applied under.
    pub request: SignedRequest,
    /// The node facts as measured when the request was checked.
    pub measured_preconditions: BTreeMap<String, String>,
    /// What the handler reported. It never contains input bytes.
    pub result: Value,
    /// Digest of every grant an authorization reset discarded, recorded
    /// before the grants were replaced. Empty for every other operation.
    pub discarded_grant_digests: Vec<String>,
    /// The signer's public key as the grant held it when the request was
    /// applied, tagged `<algorithm>:<base64>`. Set by operations whose
    /// applied effect later stands for the signer's consent, so a reader can
    /// verify the request itself without the signer's grant. Absent on every
    /// other receipt, which keeps its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<String>,
    pub recorded_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub body: ReceiptBody,
    /// Signed with the node key at the time of application.
    pub signature: String,
}

impl SignedReceipt {
    pub fn sign(body: ReceiptBody, node_key: &Ed25519SigningKey) -> Result<Self> {
        let signature = node_key.sign(&canonical_bytes(&body)?);
        let receipt = Self {
            body,
            signature: encode_signature(&signature),
        };
        ensure!(
            u64::try_from(serde_json::to_vec(&receipt)?.len())? <= MAX_RECEIPT_BYTES,
            "receipt exceeds {MAX_RECEIPT_BYTES} bytes"
        );
        Ok(receipt)
    }

    pub fn digest(&self) -> Result<String> {
        digest_of(&self.body)
    }

    pub fn verify(&self, node_key: &PublicKey) -> Result<()> {
        node_key
            .verify(
                &canonical_bytes(&self.body)?,
                &decode_signature(&self.signature)?,
            )
            .context("receipt signature does not verify")
    }
}

/// Carries the chain tip forward over receipts that rotation has dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointBody {
    pub schema: String,
    pub node_fingerprint: String,
    /// Sequence of the last receipt the checkpoint stands for.
    pub sequence: u64,
    /// Digest of that receipt's body.
    pub tip: String,
    /// Receipts dropped over the node's lifetime, this checkpoint included.
    pub dropped_receipts: u64,
    pub recorded_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub body: CheckpointBody,
    pub signature: String,
}

impl SignedCheckpoint {
    pub fn sign(body: CheckpointBody, node_key: &Ed25519SigningKey) -> Result<Self> {
        let signature = node_key.sign(&canonical_bytes(&body)?);
        Ok(Self {
            body,
            signature: encode_signature(&signature),
        })
    }

    pub fn verify(&self, node_key: &PublicKey) -> Result<()> {
        node_key
            .verify(
                &canonical_bytes(&self.body)?,
                &decode_signature(&self.signature)?,
            )
            .context("checkpoint signature does not verify")
    }
}

/// Why a request was refused. A closed set: each reason is a code in the
/// refusal receipt and a test of the application rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The document is larger than the bound, or not a request at all.
    Malformed,
    /// Written for another node.
    WrongNode,
    /// The signer holds no grant on the node.
    UnknownSigner,
    /// The grant of a signer whose class may not sign offline operations.
    SignerClassNotPermitted,
    BadSignature,
    /// The request names no grant digest.
    #[serde(rename = "offline_request_grant_missing")]
    GrantMissing,
    /// The grant on disk is not the one the request was signed under.
    GrantChanged,
    /// The grant names another origin site than the request.
    OriginMismatch,
    UnknownOperation,
    /// The grant lacks the operation's exact scope.
    ScopeNotGranted,
    /// A condition of the signer's grant is not met.
    ConditionUnmet,
    /// Authority-bearing, and the node's signed profile does not delegate it.
    NotDelegable,
    Expired,
    FromTheFuture,
    InvalidLifetime,
    InvalidArguments,
    InvalidInputs,
    /// The request digest is already in the ledger.
    Replayed,
    /// Signed against a ledger head the ledger has since moved past.
    StaleLedgerHead,
    PreconditionFailed,
    InputMissing,
    InputMismatch,
    InputOversized,
    ExpectedResultMismatch,
    HandlerFailed,
    /// A receipt-first handler refused the request before any receipt was
    /// written, with a typed code of its own in the detail.
    HandlerRefused,
    /// The handler failed, or the node died inside it, three startups running.
    Stuck,
    /// The inbox of a running node holds as many requests as it may.
    InboxFull,
    /// The node's init completion records no offline limits, so it cannot
    /// judge any request's lifetime or inbox.
    OfflineLimitsUnconfigured,
}

impl RefusalReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::WrongNode => "wrong_node",
            Self::UnknownSigner => "unknown_signer",
            Self::SignerClassNotPermitted => "signer_class_not_permitted",
            Self::BadSignature => "bad_signature",
            Self::GrantMissing => GRANT_MISSING,
            Self::GrantChanged => "grant_changed",
            Self::OriginMismatch => "origin_mismatch",
            Self::UnknownOperation => "unknown_operation",
            Self::ScopeNotGranted => "scope_not_granted",
            Self::ConditionUnmet => "condition_unmet",
            Self::NotDelegable => "not_delegable",
            Self::Expired => "expired",
            Self::FromTheFuture => "from_the_future",
            Self::InvalidLifetime => "invalid_lifetime",
            Self::InvalidArguments => "invalid_arguments",
            Self::InvalidInputs => "invalid_inputs",
            Self::Replayed => "replayed",
            Self::StaleLedgerHead => "stale_ledger_head",
            Self::PreconditionFailed => "precondition_failed",
            Self::InputMissing => "input_missing",
            Self::InputMismatch => "input_mismatch",
            Self::InputOversized => "input_oversized",
            Self::ExpectedResultMismatch => "expected_result_mismatch",
            Self::HandlerFailed => "handler_failed",
            Self::HandlerRefused => "handler_refused",
            Self::Stuck => "stuck",
            Self::InboxFull => "inbox_full",
            Self::OfflineLimitsUnconfigured => "offline_limits_unconfigured",
        }
    }
}

/// A refusal: the reason and the specifics. Never carries input bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: RefusalReason,
    pub detail: String,
    /// The refusal came from a read that failed, not from what was read. A
    /// validly signed request is not discarded for it: it waits for the next
    /// startup, bounded by its own expiry and the attempt counter.
    pub retryable: bool,
}

impl Refusal {
    /// The refusal of a document that did not parse as a request: one that
    /// names no grant digest has its own reason, any other is malformed.
    pub fn unparsed(error: &anyhow::Error) -> Self {
        let detail = format!("{error:#}");
        let reason = if detail.starts_with(GRANT_MISSING) {
            RefusalReason::GrantMissing
        } else {
            RefusalReason::Malformed
        };
        Self::new(reason, detail)
    }

    pub fn new(reason: RefusalReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
            retryable: false,
        }
    }

    pub fn retryable(reason: RefusalReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
            retryable: true,
        }
    }
}

/// Most bytes of a handler's result a receipt or intent record carries. A
/// larger result is replaced by its length and digest, so one handler cannot
/// make a receipt too large to write.
pub const MAX_RESULT_BYTES: usize = 32 * 1024;

/// The result as it is recorded: itself when it fits, otherwise a marker
/// naming its size and digest.
pub fn bound_result(result: Value) -> Value {
    match serde_json::to_vec(&result) {
        Ok(bytes) if bytes.len() <= MAX_RESULT_BYTES => result,
        Ok(bytes) => serde_json::json!({
            "result_truncated": true,
            "result_bytes": bytes.len(),
            "result_sha256": lillux::sha256_hex(&bytes),
        }),
        Err(error) => serde_json::json!({
            "result_truncated": true,
            "result_error": error.to_string(),
        }),
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason.code(), self.detail)
    }
}

impl std::error::Error for Refusal {}

/// The refusal receipt for one (request, reason). Repeats of the same pair
/// raise `occurrences` instead of adding receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalBody {
    pub schema: String,
    pub node_fingerprint: String,
    /// The request's digest when it parsed; otherwise the digest of the
    /// bytes that were refused.
    pub request_digest: String,
    pub operation: Option<String>,
    pub signer_fingerprint: Option<String>,
    pub reason: RefusalReason,
    pub detail: String,
    pub occurrences: u64,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRefusal {
    pub body: RefusalBody,
    pub signature: String,
}

impl SignedRefusal {
    pub fn sign(body: RefusalBody, node_key: &Ed25519SigningKey) -> Result<Self> {
        let signature = node_key.sign(&canonical_bytes(&body)?);
        Ok(Self {
            body,
            signature: encode_signature(&signature),
        })
    }

    pub fn verify(&self, node_key: &PublicKey) -> Result<()> {
        node_key
            .verify(
                &canonical_bytes(&self.body)?,
                &decode_signature(&self.signature)?,
            )
            .context("refusal signature does not verify")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> RequestBody {
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: "a".repeat(64),
            signer_fingerprint: "b".repeat(64),
            signer_grant_digest: Some("c".repeat(64)),
            signer_origin_site_id: None,
            operation: "node.allow-restart".to_owned(),
            arguments: serde_json::json!({}),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-10-28T00:00:00Z".to_owned(),
            not_after: "2026-10-28T01:00:00Z".to_owned(),
        }
    }

    #[test]
    fn digest_is_stable_under_reencoding() {
        let key = lillux::crypto::generate_signing_key();
        let request = SignedRequest::sign(body(), &key).unwrap();
        let pretty = serde_json::to_vec_pretty(&request).unwrap();
        let reparsed = SignedRequest::parse(&pretty).unwrap();
        assert_eq!(request.digest().unwrap(), reparsed.digest().unwrap());
        reparsed.verify_signature(&key.public_key()).unwrap();
    }

    #[test]
    fn a_tampered_body_does_not_verify() {
        let key = lillux::crypto::generate_signing_key();
        let mut request = SignedRequest::sign(body(), &key).unwrap();
        request.body.operation = "node.reset.authorization".to_owned();
        assert!(request.verify_signature(&key.public_key()).is_err());
    }

    #[test]
    fn every_request_names_its_grant_and_the_origin_site_is_optional() {
        // A grant digest and no site: a request signed on the node's own
        // machine.
        body().validate_shape().unwrap();
        // The same with the site the grant is bound to.
        let mut remote = body();
        remote.signer_origin_site_id = Some("site:origin".to_owned());
        remote.validate_shape().unwrap();
        // No grant digest is refused with its code and cure, with or without
        // a site.
        for site in [None, Some("site:origin".to_owned())] {
            let mut missing = body();
            missing.signer_grant_digest = None;
            missing.signer_origin_site_id = site;
            let error = missing.validate_shape().unwrap_err().to_string();
            assert!(error.starts_with(GRANT_MISSING), "{error}");
            assert!(error.contains("sign the request again"), "{error}");
        }
        // A digest that is not a digest is refused.
        let mut bad = body();
        bad.signer_grant_digest = Some("not-a-digest".to_owned());
        assert!(bad.validate_shape().is_err());
    }

    #[test]
    fn lifetime_is_bounded() {
        let mut long = body();
        long.not_after = "2026-10-29T00:00:01Z".to_owned();
        assert!(long.validate_lifetime(24 * 60 * 60).is_err());
        long.not_after = "2026-10-29T00:00:00Z".to_owned();
        long.validate_lifetime(24 * 60 * 60).unwrap();
        let mut backwards = body();
        backwards.not_after = backwards.issued_at.clone();
        assert!(backwards.validate_lifetime(24 * 60 * 60).is_err());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let key = lillux::crypto::generate_signing_key();
        let request = SignedRequest::sign(body(), &key).unwrap();
        let mut value = serde_json::to_value(&request).unwrap();
        value["body"]["extra"] = serde_json::json!(1);
        assert!(SignedRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn oversized_documents_are_refused_unparsed() {
        let bytes = vec![b' '; usize::try_from(MAX_REQUEST_BYTES).unwrap() + 1];
        assert!(SignedRequest::parse(&bytes).is_err());
    }

    #[test]
    fn an_oversized_result_is_recorded_by_size_and_digest() {
        let small = serde_json::json!({ "ok": true });
        assert_eq!(bound_result(small.clone()), small);
        let big = serde_json::json!({ "blob": "x".repeat(MAX_RESULT_BYTES) });
        let bounded = bound_result(big);
        assert_eq!(bounded["result_truncated"], true);
        assert!(serde_json::to_vec(&bounded).unwrap().len() < 1024);
    }

    #[test]
    fn genesis_head_binds_the_node() {
        assert_ne!(
            genesis_ledger_head(&"a".repeat(64)),
            genesis_ledger_head(&"b".repeat(64))
        );
    }
}

#[cfg(test)]
mod instant_tests {
    use super::*;

    #[test]
    fn an_instant_is_only_the_canonical_encoding() {
        let at = CanonicalInstant::parse("issued_at", "2026-10-29T01:02:03Z").unwrap();
        assert_eq!(at.encode(), "2026-10-29T01:02:03Z");
        assert_eq!(CanonicalInstant::from_unix_secs(at.unix_secs()), at);
        for text in [
            "2026-10-29T01:02:03+00:00",
            "2026-10-29T01:02:03.000Z",
            "2026-10-29T14:02:03+13:00",
            "2026-10-29 01:02:03Z",
            "2026-02-30T01:02:03Z",
        ] {
            assert!(
                CanonicalInstant::parse("issued_at", text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn instants_compare_by_their_seconds() {
        let earlier = CanonicalInstant::parse("a", "2026-10-29T01:02:03Z").unwrap();
        let later = CanonicalInstant::parse("b", "2026-10-29T01:02:04Z").unwrap();
        assert!(earlier < later);
    }
}
