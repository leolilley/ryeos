//! Principal records: a root key's signed inception plus a hash-chained list
//! of events signed by the principal's own keys.
//!
//! The principal id is the root key's solo id. The record carries the root
//! key's signed inception body ([`SignedPrincipalInception`]), which states
//! where the root key's private half is held. Events add keys, retire them,
//! revoke them, and vouch for statements a revoked key made. Every event names
//! the digest of the one before it (the first names the inception body's
//! digest), so a record is one line of history and two different events at one
//! sequence number are a fork. Digests are written `sha256:<hex>`; the
//! principal id keeps its bare hex.
//!
//! This module is pure: it holds no store, reads no clock and does no I/O.
//! There are no time fields; order is the sequence number alone.
//!
//! Rules checked by [`PrincipalRecord::verify`]:
//! * the record's principal is the solo principal of the root key it carries;
//! * the inception names that principal and root key, states a known custody
//!   and is signed by the root key;
//! * sequence numbers run 1, 2, 3 ... with no gap and no repeat;
//! * each event's signer is a key that is active just before the event (the
//!   root is active from inception; an added key is active until it is
//!   retired or revoked) and differs from the event's subject;
//! * an added key signs its own addition too, and was never in the record in
//!   any state; a retired key must have been active, and a revoked key active
//!   or retired (a revoked key is never retired or revoked again);
//! * a vouch names a revoked key.
//!
//! The third-party reading of a key is [`VerifiedPrincipalRecord::statement_standing`].

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use lillux::DigestParseError;
use lillux::Sha256Digest;
use lillux::crypto::{Ed25519SigningKey, Signature, Signer as _};
use ryeos_state::principal_id::PrincipalId;
use serde::{Deserialize, Serialize};

use super::{KeyCustody, SignedPrincipalInception};

/// Schema tag of the signed event body.
pub const PRINCIPAL_EVENT_SCHEMA: &str = "ryeos/principal-event/v2";
/// Domain separator of the event digest.
const SIGNING_DOMAIN: &str = "ryeos-principal-event-v1";
/// Most events one record may hold.
pub const MAX_PRINCIPAL_EVENTS: usize = 256;
/// Most vouched digests one record may hold in total.
pub const MAX_PRINCIPAL_VOUCHED: usize = 1024;
/// Largest serialized signed event, in bytes.
pub const MAX_PRINCIPAL_EVENT_BYTES: usize = 64 * 1024;

fn digest_refusal(field: &'static str, error: DigestParseError) -> PrincipalRecordRefusal {
    match error {
        DigestParseError::Untagged => PrincipalRecordRefusal::DigestUntagged { field },
        error => PrincipalRecordRefusal::DigestRefused { field, error },
    }
}

/// Why `value` is not an `fp:<64 lowercase hex>` key, or `None` when it is.
fn fingerprint_problem(value: &str) -> Option<String> {
    let hex = value.strip_prefix("fp:").unwrap_or_default();
    lillux::crypto::Fingerprint::parse(hex)
        .err()
        .map(|error| error.to_string())
}

/// Why a record was not accepted. Every refusal has a stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrincipalRecordRefusal {
    #[error("principal_record_root_mismatch: {0}")]
    RootMismatch(String),
    #[error("principal_record_foreign_event: event {seq} belongs to another principal")]
    ForeignEvent { seq: u64 },
    #[error("principal_record_seq_gap: expected event {expected}, found {found}")]
    SeqGap { expected: u64, found: u64 },
    #[error("principal_record_broken_chain: event {seq} does not name the digest before it")]
    BrokenChain { seq: u64 },
    #[error("principal_record_fork: two different events at seq {seq}")]
    Fork { seq: u64 },
    #[error("principal_record_bad_signature: event {seq}: {reason}")]
    BadSignature { seq: u64, reason: &'static str },
    #[error(
        "principal_record_signer_not_active: event {seq} is signed by a key that is not active"
    )]
    SignerNotActive { seq: u64 },
    #[error("principal_record_self_event: event {seq} has the same key as signer and subject")]
    SelfEvent { seq: u64 },
    #[error("principal_record_key_already_present: event {seq} adds a key the record already has")]
    KeyAlreadyPresent { seq: u64 },
    #[error("principal_record_subject_not_eligible: event {seq} names a key that cannot take it")]
    SubjectNotEligible { seq: u64 },
    #[error(
        "principal_record_vouch_subject_not_revoked: event {seq} vouches for a key that is not revoked"
    )]
    VouchSubjectNotRevoked { seq: u64 },
    #[error(
        "principal_record_key_untagged: {field} is not a tagged <algorithm>:<base64> key; the \
         record was written before keys were tagged and must be issued again on this release"
    )]
    KeyUntagged { field: &'static str },
    #[error(
        "principal_record_digest_untagged: {field} is not a tagged `sha256:<hex>` digest; the \
         record was written before digests were tagged and must be issued again on this release"
    )]
    DigestUntagged { field: &'static str },
    #[error("{}: {field}: {error}", .error.code())]
    DigestRefused {
        field: &'static str,
        error: DigestParseError,
    },
    #[error("key_algorithm_not_admitted_for_role: {field}: {refusal}")]
    KeyNotAdmitted {
        field: &'static str,
        refusal: lillux::crypto::key::KeyNotAdmitted,
    },
    #[error(
        "principal_record_schema_retired: event {seq} has the retired schema {found}; the \
         record must be issued again on this release"
    )]
    SchemaRetired { seq: u64, found: String },
    #[error(
        "principal_record_event_kind_unknown: event {seq} has a kind this release does not know"
    )]
    EventKindUnknown { seq: u64 },
    #[error("principal_record_inception_missing: the record carries no signed inception")]
    InceptionMissing,
    #[error("principal_record_inception_malformed: {0}")]
    InceptionMalformed(String),
    #[error("principal_record_inception_signature: the inception is not signed by the root key")]
    InceptionSignature,
    #[error("principal_record_custody_missing: event {seq} states no custody (0 is the inception)")]
    CustodyMissing { seq: u64 },
    #[error(
        "principal_record_custody_unknown: event {seq} states a custody this release does not \
         know (0 is the inception)"
    )]
    CustodyUnknown { seq: u64 },
    #[error("principal_record_malformed: {0}")]
    Malformed(String),
    #[error("principal_record_too_large: {0}")]
    TooLarge(String),
}

impl PrincipalRecordRefusal {
    /// The stable machine code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RootMismatch(_) => "principal_record_root_mismatch",
            Self::ForeignEvent { .. } => "principal_record_foreign_event",
            Self::SeqGap { .. } => "principal_record_seq_gap",
            Self::BrokenChain { .. } => "principal_record_broken_chain",
            Self::Fork { .. } => "principal_record_fork",
            Self::BadSignature { .. } => "principal_record_bad_signature",
            Self::SignerNotActive { .. } => "principal_record_signer_not_active",
            Self::SelfEvent { .. } => "principal_record_self_event",
            Self::KeyAlreadyPresent { .. } => "principal_record_key_already_present",
            Self::SubjectNotEligible { .. } => "principal_record_subject_not_eligible",
            Self::VouchSubjectNotRevoked { .. } => "principal_record_vouch_subject_not_revoked",
            Self::KeyUntagged { .. } => "principal_record_key_untagged",
            Self::DigestUntagged { .. } => "principal_record_digest_untagged",
            Self::DigestRefused { error, .. } => error.code(),
            Self::KeyNotAdmitted { refusal, .. } => refusal.code(),
            Self::SchemaRetired { .. } => "principal_record_schema_retired",
            Self::EventKindUnknown { .. } => "principal_record_event_kind_unknown",
            Self::InceptionMissing => "principal_record_inception_missing",
            Self::InceptionMalformed(_) => "principal_record_inception_malformed",
            Self::InceptionSignature => "principal_record_inception_signature",
            Self::CustodyMissing { .. } => "principal_record_custody_missing",
            Self::CustodyUnknown { .. } => "principal_record_custody_unknown",
            Self::Malformed(_) => "principal_record_malformed",
            Self::TooLarge(_) => "principal_record_too_large",
        }
    }
}

/// What an event does to its subject key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalEventKind {
    /// The subject joins the principal; it signs its own addition.
    AddKey,
    /// The subject stops signing but its past statements stand.
    RetireKey,
    /// The subject is compromised; its statements stand only if vouched.
    RevokeKey,
    /// Statements by a revoked subject are vouched for after the fact.
    Vouch,
    /// Any kind this build does not know. It is read so the record can be
    /// refused typed (`principal_record_event_kind_unknown`), never applied.
    #[serde(other)]
    Unknown,
}

/// The signed body of one event. Fields serialize in this order with no
/// whitespace; `subject_public` and `custody` are omitted when absent and
/// `vouched` is omitted when empty, and that serialization is what the digest
/// covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalEventBody {
    pub schema: String,
    /// `pid:v1:<hex>` of the principal the event belongs to.
    pub principal: String,
    /// Position in the record, starting at 1.
    pub seq: u64,
    /// Tagged `sha256:<hex>` digest of event `seq - 1`; for event 1, the
    /// tagged inception digest.
    pub previous: String,
    pub kind: PrincipalEventKind,
    /// `fp:<hex>` of the key the event is about.
    pub subject: String,
    /// Tagged `<algorithm>:<base64>` public key of `subject`; required for
    /// `add_key`, forbidden otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_public: Option<String>,
    /// Where the private half of `subject` is held; required for `add_key`,
    /// forbidden otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<KeyCustody>,
    /// Tagged `sha256:<hex>` statement digests, sorted and unique. Allowed on `revoke_key`,
    /// required non-empty on `vouch`, forbidden otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vouched: Vec<String>,
    /// `fp:<hex>` of the principal key that signs the event.
    pub signer: String,
    /// Tagged `<algorithm>:<base64>` public key of `signer`.
    pub signer_public: String,
}

impl PrincipalEventBody {
    fn signing_string(&self) -> Result<String, PrincipalRecordRefusal> {
        let body = serde_json::to_string(self).map_err(|error| {
            PrincipalRecordRefusal::Malformed(format!("serialize body: {error}"))
        })?;
        Ok(format!("{SIGNING_DOMAIN}\n{body}"))
    }

    /// The event digest, `sha256:<64 lowercase hex>`.
    pub fn digest(&self) -> Result<String, PrincipalRecordRefusal> {
        Ok(Sha256Digest::of(self.signing_string()?.as_bytes()).to_string())
    }

    /// The bare hex of the event digest, the text both signatures cover.
    fn signing_text(&self) -> Result<String, PrincipalRecordRefusal> {
        Ok(Sha256Digest::of(self.signing_string()?.as_bytes()).to_bare_hex())
    }

    /// Check that `previous` and every `vouched` entry are tagged SHA-256
    /// digests, and return the parsed `vouched` entries.
    fn parsed_digests(&self) -> Result<Vec<Sha256Digest>, PrincipalRecordRefusal> {
        Sha256Digest::parse(&self.previous).map_err(|error| digest_refusal("previous", error))?;
        self.vouched
            .iter()
            .map(|entry| {
                Sha256Digest::parse(entry).map_err(|error| digest_refusal("vouched", error))
            })
            .collect()
    }

    fn shape_check(&self) -> Result<(), PrincipalRecordRefusal> {
        let malformed = |reason: &str| Err(PrincipalRecordRefusal::Malformed(reason.to_owned()));
        // The retired schema, whose keys were untagged base64.
        if self.schema == "ryeos/principal-event/v1" {
            return Err(PrincipalRecordRefusal::SchemaRetired {
                seq: self.seq,
                found: self.schema.clone(),
            });
        }
        if self.schema != PRINCIPAL_EVENT_SCHEMA {
            return malformed("unknown schema");
        }
        if self.principal.parse::<PrincipalId>().is_err() {
            return malformed("principal is not a `pid:v1:` id");
        }
        if let Some(reason) = fingerprint_problem(&self.subject) {
            return malformed(&format!("subject is not a canonical `fp:` key: {reason}"));
        }
        if let Some(reason) = fingerprint_problem(&self.signer) {
            return malformed(&format!("signer is not a canonical `fp:` key: {reason}"));
        }
        if self.vouched.windows(2).any(|pair| pair[0] >= pair[1]) {
            return malformed("vouched is not sorted and unique");
        }
        match self.kind {
            PrincipalEventKind::Unknown => {
                return Err(PrincipalRecordRefusal::EventKindUnknown { seq: self.seq });
            }
            PrincipalEventKind::AddKey => {
                if self.subject_public.is_none() {
                    return malformed("add_key needs subject_public");
                }
                if !self.vouched.is_empty() {
                    return malformed("add_key takes no vouched list");
                }
                match self.custody {
                    None => return Err(PrincipalRecordRefusal::CustodyMissing { seq: self.seq }),
                    Some(KeyCustody::Unknown) => {
                        return Err(PrincipalRecordRefusal::CustodyUnknown { seq: self.seq });
                    }
                    Some(_) => {}
                }
            }
            PrincipalEventKind::RetireKey => {
                if self.subject_public.is_some() {
                    return malformed("retire_key takes no subject_public");
                }
                if self.custody.is_some() {
                    return malformed("retire_key takes no custody");
                }
                if !self.vouched.is_empty() {
                    return malformed("retire_key takes no vouched list");
                }
            }
            PrincipalEventKind::RevokeKey => {
                if self.subject_public.is_some() {
                    return malformed("revoke_key takes no subject_public");
                }
                if self.custody.is_some() {
                    return malformed("revoke_key takes no custody");
                }
            }
            PrincipalEventKind::Vouch => {
                if self.subject_public.is_some() {
                    return malformed("vouch takes no subject_public");
                }
                if self.custody.is_some() {
                    return malformed("vouch takes no custody");
                }
                if self.vouched.is_empty() {
                    return malformed("vouch needs a non-empty vouched list");
                }
            }
        }
        Ok(())
    }
}

/// One event with its signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPrincipalEvent {
    pub body: PrincipalEventBody,
    /// Base64 signature by `signer` over the digest text.
    pub signature: String,
    /// Base64 signature by the subject key over the same text; required for
    /// `add_key` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_signature: Option<String>,
}

fn encode_signature(signature: Signature) -> String {
    base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
}

impl SignedPrincipalEvent {
    /// Sign `body` with the signer key and, for `add_key`, the subject key.
    pub fn sign(
        body: PrincipalEventBody,
        signer: &Ed25519SigningKey,
        subject: Option<&Ed25519SigningKey>,
    ) -> Result<Self, PrincipalRecordRefusal> {
        let bytes = body.signing_text()?.into_bytes();
        Ok(Self {
            signature: encode_signature(signer.sign(&bytes)),
            subject_signature: subject.map(|key| encode_signature(key.sign(&bytes))),
            body,
        })
    }

    /// The event digest.
    pub fn digest(&self) -> Result<String, PrincipalRecordRefusal> {
        self.body.digest()
    }
}

/// A principal record: the root key, its signed inception, and every event in
/// order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRecord {
    /// `pid:v1:<hex>`; must be the solo principal of the root key.
    pub principal: String,
    /// Tagged `<algorithm>:<base64>` public key of the root.
    pub root_public: String,
    /// The root key's signed inception; required. It is read when absent so
    /// the record is refused typed (`principal_record_inception_missing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inception: Option<SignedPrincipalInception>,
    pub events: Vec<SignedPrincipalEvent>,
}

/// Where a key stands in a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKeyState {
    Active,
    Retired,
    Revoked,
}

/// What a third party does with a statement a key made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalStanding {
    Accepted,
    Refused { code: &'static str },
}

/// How a new record relates to a pinned one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalHeadRelation {
    /// The new record has the old record's events and more.
    Extends,
    /// Both hold the same events.
    Same,
    /// The new record is a strict prefix of the old one (it is older).
    Behind,
    /// The records disagree from event `seq` on. Records of different
    /// principals, or of one principal with different inceptions, share no
    /// history and diverge at event 1.
    Fork { seq: u64 },
}

/// What the node knows about who owns a record: the operator's principals and
/// key fingerprints. It decides the role a record's keys are judged under, so
/// no caller chooses that role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalOwnerFacts {
    operator_principals: HashSet<String>,
    operator_fingerprints: HashSet<String>,
}

impl PrincipalOwnerFacts {
    /// Facts naming these operator key fingerprints (bare hex or `fp:<hex>`)
    /// and the solo principal of each.
    pub fn from_operator_fingerprints(fingerprints: impl IntoIterator<Item = String>) -> Self {
        let mut facts = Self::default();
        for fingerprint in fingerprints {
            let bare = fingerprint
                .strip_prefix("fp:")
                .unwrap_or(&fingerprint)
                .to_owned();
            if let Ok(principal) = PrincipalId::solo(&format!("fp:{bare}")) {
                facts.operator_principals.insert(principal.to_string());
            }
            facts.operator_fingerprints.insert(bare);
        }
        facts
    }

    /// The node's facts: every Active operator-role signer record under
    /// `app_root`, verified under the node key.
    pub fn load(
        app_root: &std::path::Path,
        node_key: &lillux::crypto::PublicKey,
    ) -> Result<Self, super::TrustError> {
        let records = super::load_signer_records(&super::signers_dir(app_root), node_key)?;
        Ok(Self::from_operator_fingerprints(
            records
                .into_iter()
                .filter(|record| {
                    record.role == super::SignerRole::Operator
                        && record.status == super::SignerStatus::Active
                })
                .map(|record| record.fingerprint),
        ))
    }

    fn names_operator_key(&self, fingerprint: &str) -> bool {
        self.operator_fingerprints
            .contains(fingerprint.strip_prefix("fp:").unwrap_or(fingerprint))
    }
}

/// A record key from its tagged form, admitted for `role` from `table`. An
/// untagged key and an algorithm the role does not admit are refused typed;
/// nothing is inferred from a key's length.
fn record_key(
    table: &[lillux::crypto::KeyRoleEntry],
    role: &'static str,
    field: &'static str,
    text: &str,
) -> Result<lillux::crypto::PublicKey, PrincipalRecordRefusal> {
    use lillux::crypto::RoleKeyRefusal;
    use lillux::crypto::key::KeyParseError;
    lillux::crypto::admit_tagged_in(table, text, role).map_err(|refusal| match refusal {
        RoleKeyRefusal::Malformed(KeyParseError::MissingTag) => {
            PrincipalRecordRefusal::KeyUntagged { field }
        }
        RoleKeyRefusal::NotAdmitted(refusal) => {
            PrincipalRecordRefusal::KeyNotAdmitted { field, refusal }
        }
        RoleKeyRefusal::Malformed(error) => {
            PrincipalRecordRefusal::Malformed(format!("{field}: {}: {error}", error.code()))
        }
    })
}

/// The key `text` names, which must hash to `expected_fp`.
fn event_key(
    table: &[lillux::crypto::KeyRoleEntry],
    role: &'static str,
    field: &'static str,
    text: &str,
    expected_fp: &str,
    seq: u64,
    mismatch: &'static str,
) -> Result<lillux::crypto::PublicKey, PrincipalRecordRefusal> {
    let key = record_key(table, role, field, text)?;
    if format!("fp:{}", key.fingerprint().to_hex()) == expected_fp {
        Ok(key)
    } else {
        Err(PrincipalRecordRefusal::BadSignature {
            seq,
            reason: mismatch,
        })
    }
}

fn check_signature(key: &lillux::crypto::PublicKey, signature: &str, bytes: &[u8]) -> bool {
    super::keys::verify_base64(key, bytes, signature).is_ok()
}

/// A record that passed [`PrincipalRecord::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipalRecord {
    principal: PrincipalId,
    inception_digest: String,
    digests: Vec<String>,
    keys: Vec<(String, PrincipalKeyState)>,
    /// Where each key's private half is held, as its inception or add-key
    /// act states it.
    custody: Vec<(String, KeyCustody)>,
    vouched: HashMap<String, HashSet<Sha256Digest>>,
    events: Vec<(u64, PrincipalEventKind, String)>,
}

impl VerifiedPrincipalRecord {
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Sequence number of the last event; 0 when there are none.
    pub fn head_seq(&self) -> u64 {
        self.digests.len() as u64
    }

    /// Tagged `sha256:<hex>` digest of the last event; the inception body's
    /// digest when there are none.
    pub fn head_digest(&self) -> &str {
        self.digests.last().unwrap_or(&self.inception_digest)
    }

    /// The inception body's digest, the anchor of the event chain.
    pub fn inception_digest(&self) -> &str {
        &self.inception_digest
    }

    /// The tagged digests of every event, in order.
    pub fn event_digests(&self) -> &[String] {
        &self.digests
    }

    /// Every event as (sequence number, kind, subject `fp:<hex>`), in order.
    pub fn events(&self) -> impl Iterator<Item = (u64, PrincipalEventKind, &str)> {
        self.events
            .iter()
            .map(|(seq, kind, subject)| (*seq, *kind, subject.as_str()))
    }

    /// State of `fp` (`fp:<hex>`), or `None` when the record never names it.
    pub fn key_state(&self, fp: &str) -> Option<PrincipalKeyState> {
        self.keys
            .iter()
            .find(|(key, _)| key == fp)
            .map(|(_, state)| *state)
    }

    /// The custody the record states for `fp` (`fp:<hex>`): the root's from
    /// its inception, any other key's from its add-key act. Stated by the
    /// key's holder; the record proves who stated it, not that it is so.
    pub fn stated_custody(&self, fp: &str) -> Option<KeyCustody> {
        self.custody
            .iter()
            .find(|(key, _)| key == fp)
            .map(|(_, custody)| *custody)
    }

    /// Every key and its state, in the order the keys were added (the root
    /// first).
    pub fn keys(&self) -> impl Iterator<Item = (&str, PrincipalKeyState)> {
        self.keys.iter().map(|(fp, state)| (fp.as_str(), *state))
    }

    /// True only if `statement_digest` is in the vouched list of a
    /// `revoke_key` or `vouch` event whose subject is `fp`. The record stores
    /// tagged digests; callers hold bare content digests, so the comparison is
    /// by value and `statement_digest` may be bare or `sha256:`-tagged.
    pub fn is_vouched(&self, fp: &str, statement_digest: &str) -> bool {
        let Some(wanted) = Sha256Digest::parse(statement_digest)
            .or_else(|_| Sha256Digest::from_bare_hex(statement_digest))
            .ok()
        else {
            return false;
        };
        self.vouched
            .get(fp)
            .is_some_and(|set| set.contains(&wanted))
    }

    /// How a third party treats a statement `fp` made, identified by its
    /// digest. Active and retired keys stand; a revoked key stands only for
    /// vouched statements; a key the record never names does not stand.
    pub fn statement_standing(&self, fp: &str, statement_digest: &str) -> PrincipalStanding {
        match self.key_state(fp) {
            Some(PrincipalKeyState::Active | PrincipalKeyState::Retired) => {
                PrincipalStanding::Accepted
            }
            Some(PrincipalKeyState::Revoked) if self.is_vouched(fp, statement_digest) => {
                PrincipalStanding::Accepted
            }
            Some(PrincipalKeyState::Revoked) => PrincipalStanding::Refused {
                code: "principal_key_revoked",
            },
            None => PrincipalStanding::Refused {
                code: "principal_key_not_in_record",
            },
        }
    }
}

/// Relate `new` to a pinned `old`: `new` extends `old` when both have the same
/// inception and `old`'s event digests are a prefix of `new`'s.
pub fn compare_principal_heads(
    old: &VerifiedPrincipalRecord,
    new: &VerifiedPrincipalRecord,
) -> PrincipalHeadRelation {
    if old.principal != new.principal || old.inception_digest != new.inception_digest {
        return PrincipalHeadRelation::Fork { seq: 1 };
    }
    let common = old.digests.len().min(new.digests.len());
    if let Some(index) = (0..common).find(|&index| old.digests[index] != new.digests[index]) {
        return PrincipalHeadRelation::Fork {
            seq: index as u64 + 1,
        };
    }
    match old.digests.len().cmp(&new.digests.len()) {
        std::cmp::Ordering::Equal => PrincipalHeadRelation::Same,
        std::cmp::Ordering::Less => PrincipalHeadRelation::Extends,
        std::cmp::Ordering::Greater => PrincipalHeadRelation::Behind,
    }
}

impl PrincipalRecord {
    /// A record rooted at `root` with its signed inception stating `custody`
    /// and no events.
    pub fn incept(
        root: &Ed25519SigningKey,
        custody: KeyCustody,
    ) -> Result<Self, PrincipalRecordRefusal> {
        let inception = SignedPrincipalInception::sign(root, custody)?;
        Ok(Self {
            principal: inception.body.principal.clone(),
            root_public: inception.body.subject_public.clone(),
            inception: Some(inception),
            events: Vec::new(),
        })
    }

    /// Check every rule and replay the events into a [`VerifiedPrincipalRecord`].
    /// With no owner facts every key is judged under the operator row, the
    /// strictest. Only tests call it: every node path (pin write, pin read,
    /// pin plan) uses [`Self::verify_owned`] with the node's own facts.
    #[cfg(any(test, feature = "test-support"))]
    pub fn verify(&self) -> Result<VerifiedPrincipalRecord, PrincipalRecordRefusal> {
        self.verify_judged(lillux::crypto::KEY_ROLES, None)
    }

    /// [`Self::verify`] judging the keys under the row the record's owner
    /// takes: the operator row for the operator's principal or a record that
    /// holds an operator key, the principal-key row for any other.
    pub fn verify_owned(
        &self,
        facts: &PrincipalOwnerFacts,
    ) -> Result<VerifiedPrincipalRecord, PrincipalRecordRefusal> {
        self.verify_judged(lillux::crypto::KEY_ROLES, Some(facts))
    }

    /// The role this record's keys are judged under.
    fn key_role(&self, facts: Option<&PrincipalOwnerFacts>) -> &'static str {
        use lillux::crypto::role;
        let Some(facts) = facts else {
            return role::OPERATOR;
        };
        let holds_operator_key = self.events.iter().any(|event| {
            facts.names_operator_key(&event.body.signer)
                || facts.names_operator_key(&event.body.subject)
        });
        if facts.operator_principals.contains(&self.principal) || holds_operator_key {
            role::OPERATOR
        } else {
            role::PRINCIPAL_KEY
        }
    }

    fn verify_judged(
        &self,
        table: &[lillux::crypto::KeyRoleEntry],
        facts: Option<&PrincipalOwnerFacts>,
    ) -> Result<VerifiedPrincipalRecord, PrincipalRecordRefusal> {
        use PrincipalRecordRefusal as R;
        let role = self.key_role(facts);

        let principal: PrincipalId = self
            .principal
            .parse()
            .map_err(|_| R::Malformed("principal is not a `pid:v1:` id".into()))?;
        let root_key = record_key(table, role, "root_public", &self.root_public)?;
        let root_fp = format!("fp:{}", root_key.fingerprint().to_hex());
        let expected = PrincipalId::solo(&root_fp).map_err(|error| {
            R::RootMismatch(format!("root key has no solo principal: {error:#}"))
        })?;
        if expected != principal {
            return Err(R::RootMismatch(
                "the principal is not the solo principal of the root key".into(),
            ));
        }
        let inception = self.inception.as_ref().ok_or(R::InceptionMissing)?;
        inception
            .body
            .shape_check(&self.principal, &self.root_public)?;
        if !check_signature(
            &root_key,
            &inception.signature,
            inception.body.signing_text()?.as_bytes(),
        ) {
            return Err(R::InceptionSignature);
        }
        let inception_digest = inception.digest()?;

        if self.events.len() > MAX_PRINCIPAL_EVENTS {
            return Err(R::TooLarge(format!(
                "a record holds at most {MAX_PRINCIPAL_EVENTS} events"
            )));
        }
        let mut vouched_total = 0usize;
        for event in &self.events {
            let size = serde_json::to_string(event)
                .map_err(|error| R::Malformed(format!("serialize event: {error}")))?
                .len();
            if size > MAX_PRINCIPAL_EVENT_BYTES {
                return Err(R::TooLarge(format!(
                    "event {} is over {MAX_PRINCIPAL_EVENT_BYTES} bytes",
                    event.body.seq
                )));
            }
            vouched_total += event.body.vouched.len();
        }
        if vouched_total > MAX_PRINCIPAL_VOUCHED {
            return Err(R::TooLarge(format!(
                "a record holds at most {MAX_PRINCIPAL_VOUCHED} vouched digests"
            )));
        }

        let mut seen = HashSet::new();
        for event in &self.events {
            if !seen.insert(event.body.seq) {
                return Err(R::Fork {
                    seq: event.body.seq,
                });
            }
        }

        let mut custody: Vec<(String, KeyCustody)> = inception
            .body
            .custody
            .map(|stated| (root_fp.clone(), stated))
            .into_iter()
            .collect();
        let mut keys: Vec<(String, PrincipalKeyState)> = vec![(root_fp, PrincipalKeyState::Active)];
        let mut digests: Vec<String> = Vec::with_capacity(self.events.len());
        let mut vouched: HashMap<String, HashSet<Sha256Digest>> = HashMap::new();
        let mut summary: Vec<(u64, PrincipalEventKind, String)> =
            Vec::with_capacity(self.events.len());

        for (index, event) in self.events.iter().enumerate() {
            let body = &event.body;
            let seq = body.seq;
            if body.principal != self.principal {
                return Err(R::ForeignEvent { seq });
            }
            let expected_seq = index as u64 + 1;
            if seq != expected_seq {
                return Err(R::SeqGap {
                    expected: expected_seq,
                    found: seq,
                });
            }
            let parsed_vouched = body.parsed_digests()?;
            let previous = digests.last().unwrap_or(&inception_digest);
            if body.previous != *previous {
                return Err(R::BrokenChain { seq });
            }
            body.shape_check()?;
            if body.signer == body.subject {
                return Err(R::SelfEvent { seq });
            }

            let digest = body.digest()?;
            let signing_text = body.signing_text()?;
            let bytes = signing_text.as_bytes();
            let bad = |reason: &'static str| R::BadSignature { seq, reason };
            let signer_key = event_key(
                table,
                role,
                "signer_public",
                &body.signer_public,
                &body.signer,
                seq,
                "signer_public does not hash to the signer",
            )?;
            if !check_signature(&signer_key, &event.signature, bytes) {
                return Err(bad("the signer signature does not verify"));
            }
            match (body.kind, &body.subject_public, &event.subject_signature) {
                (PrincipalEventKind::AddKey, Some(public), Some(signature)) => {
                    let subject_key = event_key(
                        table,
                        role,
                        "subject_public",
                        public,
                        &body.subject,
                        seq,
                        "subject_public does not hash to the subject",
                    )?;
                    if !check_signature(&subject_key, signature, bytes) {
                        return Err(bad("the subject signature does not verify"));
                    }
                }
                (PrincipalEventKind::AddKey, _, None) => {
                    return Err(bad("add_key needs subject_signature"));
                }
                (PrincipalEventKind::AddKey, None, Some(_)) => {
                    return Err(R::Malformed("add_key needs subject_public".into()));
                }
                (_, _, Some(_)) => {
                    return Err(R::Malformed(
                        "only add_key carries subject_signature".into(),
                    ));
                }
                (_, _, None) => {}
            }

            let state_of = |keys: &[(String, PrincipalKeyState)], fp: &str| {
                keys.iter()
                    .find(|(key, _)| key == fp)
                    .map(|(_, state)| *state)
            };
            if state_of(&keys, &body.signer) != Some(PrincipalKeyState::Active) {
                return Err(R::SignerNotActive { seq });
            }
            let subject_state = state_of(&keys, &body.subject);
            match body.kind {
                PrincipalEventKind::AddKey => {
                    if subject_state.is_some() {
                        return Err(R::KeyAlreadyPresent { seq });
                    }
                    keys.push((body.subject.clone(), PrincipalKeyState::Active));
                    if let Some(stated) = body.custody {
                        custody.push((body.subject.clone(), stated));
                    }
                }
                PrincipalEventKind::RetireKey | PrincipalEventKind::RevokeKey => {
                    // A retire applies to an active key; a revoke to an
                    // active or a retired one.
                    let eligible = match body.kind {
                        PrincipalEventKind::RetireKey => {
                            subject_state == Some(PrincipalKeyState::Active)
                        }
                        _ => matches!(
                            subject_state,
                            Some(PrincipalKeyState::Active | PrincipalKeyState::Retired)
                        ),
                    };
                    if !eligible {
                        return Err(R::SubjectNotEligible { seq });
                    }
                    let next = if body.kind == PrincipalEventKind::RetireKey {
                        PrincipalKeyState::Retired
                    } else {
                        PrincipalKeyState::Revoked
                    };
                    if let Some(entry) = keys.iter_mut().find(|(key, _)| *key == body.subject) {
                        entry.1 = next;
                    }
                }
                PrincipalEventKind::Vouch => {
                    if subject_state != Some(PrincipalKeyState::Revoked) {
                        return Err(R::VouchSubjectNotRevoked { seq });
                    }
                }
                // Refused by the shape check above; kept so the match stays
                // exhaustive.
                PrincipalEventKind::Unknown => return Err(R::EventKindUnknown { seq }),
            }
            if !body.vouched.is_empty() {
                vouched
                    .entry(body.subject.clone())
                    .or_default()
                    .extend(parsed_vouched.iter().copied());
            }
            digests.push(digest);
            summary.push((seq, body.kind, body.subject.clone()));
        }

        Ok(VerifiedPrincipalRecord {
            principal,
            inception_digest,
            digests,
            keys,
            custody,
            vouched,
            events: summary,
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn principal_record_for_tests(
    root: &Ed25519SigningKey,
    events: &[(PrincipalEventKind, &Ed25519SigningKey, &Ed25519SigningKey)],
) -> PrincipalRecord {
    principal_record_vouching_for_tests(root, events, &[])
}

/// A verified pin of a record rooted at `root` whose root adds each of
/// `added` and then applies each of `later` as (kind, subject), every event
/// signed by the root: for tests that join keys to an owner the way a node
/// does. Give it to [`super::TrustStore::with_pinned_record_for_tests`].
#[cfg(any(test, feature = "test-support"))]
pub fn principal_pin_with_events_for_tests(
    root: &Ed25519SigningKey,
    added: &[&Ed25519SigningKey],
    later: &[(PrincipalEventKind, &Ed25519SigningKey)],
) -> super::PrincipalPinEntry {
    let mut events: Vec<(PrincipalEventKind, &Ed25519SigningKey, &Ed25519SigningKey)> = added
        .iter()
        .map(|key| (PrincipalEventKind::AddKey, root, *key))
        .collect();
    events.extend(later.iter().map(|(kind, key)| (*kind, root, *key)));
    let record = principal_record_for_tests(root, &events)
        .verify()
        .expect("a test principal record verifies");
    super::PrincipalPinEntry {
        principal: record.principal().clone(),
        pin_id: record.head_digest().to_owned(),
        record,
    }
}

/// [`principal_pin_with_events_for_tests`] with no events after the adds.
#[cfg(any(test, feature = "test-support"))]
pub fn principal_pin_for_tests(
    root: &Ed25519SigningKey,
    added: &[&Ed25519SigningKey],
) -> super::PrincipalPinEntry {
    principal_pin_with_events_for_tests(root, added, &[])
}

/// [`principal_record_for_tests`] whose `vouch` events (signer, subject)
/// carry `vouched`, the statement digests the record vouches for (sorted and
/// unique as the verifier requires). Bare digests are written tagged.
#[cfg(any(test, feature = "test-support"))]
pub fn principal_record_vouching_for_tests(
    root: &Ed25519SigningKey,
    events: &[(PrincipalEventKind, &Ed25519SigningKey, &Ed25519SigningKey)],
    vouched: &[String],
) -> PrincipalRecord {
    use base64::Engine as _;

    let fingerprint = |key: &Ed25519SigningKey| {
        format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&key.verifying_key())
        )
    };
    let public = |key: &Ed25519SigningKey| {
        format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
        )
    };
    let mut record =
        PrincipalRecord::incept(root, KeyCustody::File).expect("a fixture record incepts");
    let principal = record.principal.clone();
    let mut previous = record
        .inception
        .as_ref()
        .expect("an incepted record has its inception")
        .digest()
        .expect("a fixture inception has a digest");
    // Callers hold bare content digests; the record stores them tagged.
    let vouched: Vec<String> = vouched
        .iter()
        .map(|digest| {
            if digest.starts_with("sha256:") {
                digest.clone()
            } else {
                format!("sha256:{digest}")
            }
        })
        .collect();
    let mut signed = Vec::new();
    for (index, (kind, signer, subject)) in events.iter().enumerate() {
        let body = PrincipalEventBody {
            schema: PRINCIPAL_EVENT_SCHEMA.to_owned(),
            principal: principal.clone(),
            seq: index as u64 + 1,
            previous: previous.clone(),
            kind: *kind,
            subject: fingerprint(subject),
            subject_public: (*kind == PrincipalEventKind::AddKey).then(|| public(subject)),
            custody: (*kind == PrincipalEventKind::AddKey).then_some(KeyCustody::File),
            vouched: if *kind == PrincipalEventKind::Vouch {
                vouched.clone()
            } else {
                Vec::new()
            },
            signer: fingerprint(signer),
            signer_public: public(signer),
        };
        let subject_signer = (*kind == PrincipalEventKind::AddKey).then_some(*subject);
        let event = SignedPrincipalEvent::sign(body, signer, subject_signer)
            .expect("a fixture event signs");
        previous = event.digest().expect("a fixture event has a digest");
        signed.push(event);
    }
    record.events = signed;
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uppercase_subject_and_signer_fingerprints_are_refused() {
        let a = key(2);
        let fx = Fx::new();
        let upper = |text: &str| {
            format!(
                "fp:{}",
                text.strip_prefix("fp:").unwrap().to_ascii_uppercase()
            )
        };
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject = upper(&body.subject);
        let error = body.shape_check().unwrap_err().to_string();
        assert!(
            error.contains("subject is not a canonical `fp:` key"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.signer = upper(&body.signer);
        let error = body.shape_check().unwrap_err().to_string();
        assert!(
            error.contains("signer is not a canonical `fp:` key"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
    }

    fn key(byte: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[byte; 32])
    }

    fn fp(key: &Ed25519SigningKey) -> String {
        format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&key.verifying_key())
        )
    }

    fn public(key: &Ed25519SigningKey) -> String {
        format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
        )
    }

    /// The stored (tagged) statement digest numbered `n`.
    fn statement(n: u8) -> String {
        format!("sha256:{}", bare_statement(n))
    }

    /// The bare content digest numbered `n`, as callers hold it.
    fn bare_statement(n: u8) -> String {
        lillux::sha256_hex(&[n])
    }

    fn tagged_digest(n: u16) -> String {
        format!("sha256:{}", lillux::sha256_hex(&n.to_be_bytes()))
    }

    fn sorted(mut digests: Vec<String>) -> Vec<String> {
        digests.sort();
        digests
    }

    /// A record being built by hand: the root is key(1).
    struct Fx {
        root: Ed25519SigningKey,
        principal: String,
        signed_inception: SignedPrincipalInception,
        inception: String,
        events: Vec<SignedPrincipalEvent>,
    }

    impl Fx {
        fn new() -> Self {
            Self::with_root(key(1))
        }

        fn with_root(root: Ed25519SigningKey) -> Self {
            let principal = PrincipalId::solo(&fp(&root)).unwrap().as_text();
            let signed_inception = SignedPrincipalInception::sign(&root, KeyCustody::File).unwrap();
            let inception = signed_inception.digest().unwrap();
            Self {
                root,
                principal,
                signed_inception,
                inception,
                events: Vec::new(),
            }
        }

        fn head(&self) -> String {
            self.events
                .last()
                .map(|event| event.digest().unwrap())
                .unwrap_or_else(|| self.inception.clone())
        }

        fn body(
            &self,
            kind: PrincipalEventKind,
            signer: &Ed25519SigningKey,
            subject: &Ed25519SigningKey,
            vouched: Vec<String>,
        ) -> PrincipalEventBody {
            PrincipalEventBody {
                schema: PRINCIPAL_EVENT_SCHEMA.to_owned(),
                principal: self.principal.clone(),
                seq: self.events.len() as u64 + 1,
                previous: self.head(),
                kind,
                subject: fp(subject),
                subject_public: (kind == PrincipalEventKind::AddKey).then(|| public(subject)),
                custody: (kind == PrincipalEventKind::AddKey).then_some(KeyCustody::File),
                vouched,
                signer: fp(signer),
                signer_public: public(signer),
            }
        }

        fn push_body(
            &mut self,
            body: PrincipalEventBody,
            signer: &Ed25519SigningKey,
            subject: &Ed25519SigningKey,
        ) {
            let subject_signer = (body.kind == PrincipalEventKind::AddKey).then_some(subject);
            self.events
                .push(SignedPrincipalEvent::sign(body, signer, subject_signer).unwrap());
        }

        fn push(
            &mut self,
            kind: PrincipalEventKind,
            signer: &Ed25519SigningKey,
            subject: &Ed25519SigningKey,
            vouched: Vec<String>,
        ) {
            let body = self.body(kind, signer, subject, vouched);
            self.push_body(body, signer, subject);
        }

        fn add(&mut self, signer: &Ed25519SigningKey, subject: &Ed25519SigningKey) {
            self.push(PrincipalEventKind::AddKey, signer, subject, Vec::new());
        }

        fn record(&self) -> PrincipalRecord {
            PrincipalRecord {
                principal: self.principal.clone(),
                root_public: public(&self.root),
                inception: Some(self.signed_inception.clone()),
                events: self.events.clone(),
            }
        }

        fn verified(&self) -> VerifiedPrincipalRecord {
            self.record().verify().unwrap()
        }
    }

    fn code(record: &PrincipalRecord) -> &'static str {
        record.verify().unwrap_err().code()
    }

    #[test]
    fn event_digest_golden_vector() {
        // Serialization is `{"schema":...,"principal":...,"seq":...,"previous":...,
        // "kind":...,"subject":...,"subject_public":...,"custody":...,"signer":...,
        // "signer_public":...}`
        // with no whitespace; `vouched` is empty and therefore omitted.
        let body = PrincipalEventBody {
            schema: PRINCIPAL_EVENT_SCHEMA.to_owned(),
            principal: format!("pid:v1:{}", "11".repeat(32)),
            seq: 1,
            previous: format!("sha256:{}", "22".repeat(32)),
            kind: PrincipalEventKind::AddKey,
            subject: format!("fp:{}", "33".repeat(32)),
            subject_public: Some("ed25519:c3ViamVjdA==".to_owned()),
            custody: Some(KeyCustody::File),
            vouched: Vec::new(),
            signer: format!("fp:{}", "44".repeat(32)),
            signer_public: "ed25519:c2lnbmVy".to_owned(),
        };
        assert_eq!(
            body.digest().unwrap(),
            "sha256:0496392516a4cbd460f9fdd2ae1517e9d5125e96584c34bc18136de3fac0753d"
        );
    }

    #[test]
    fn a_valid_record_replays_into_key_states() {
        let (a, b) = (key(2), key(3));
        let mut fx = Fx::new();
        assert_eq!(fx.verified().head_seq(), 0);
        assert_eq!(fx.verified().head_digest(), fx.inception);
        fx.add(&fx.root.clone(), &a);
        fx.add(&a, &b);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        let verified = fx.verified();
        assert_eq!(verified.head_seq(), 3);
        assert_eq!(verified.head_digest(), fx.head());
        assert_eq!(verified.principal().as_text(), fx.principal);
        assert_eq!(
            verified.key_state(&fp(&fx.root)),
            Some(PrincipalKeyState::Active)
        );
        assert_eq!(
            verified.key_state(&fp(&a)),
            Some(PrincipalKeyState::Retired)
        );
        assert_eq!(verified.key_state(&fp(&b)), Some(PrincipalKeyState::Active));
        assert_eq!(verified.key_state(&fp(&key(9))), None);
        let order: Vec<&str> = verified.keys().map(|(fp, _)| fp).collect();
        assert_eq!(order, [fp(&fx.root), fp(&a), fp(&b)]);
    }

    #[test]
    fn root_mismatch() {
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &key(2));
        let mut record = fx.record();
        record.principal = Fx::with_root(key(7)).principal;
        assert_eq!(code(&record), "principal_record_root_mismatch");
        let mut record = fx.record();
        record.root_public = public(&key(7));
        assert_eq!(code(&record), "principal_record_root_mismatch");
    }

    #[test]
    fn foreign_event() {
        let mut fx = Fx::new();
        let mut body = fx.body(
            PrincipalEventKind::AddKey,
            &fx.root.clone(),
            &key(2),
            Vec::new(),
        );
        body.principal = Fx::with_root(key(7)).principal;
        fx.push_body(body, &fx.root.clone(), &key(2));
        assert_eq!(code(&fx.record()), "principal_record_foreign_event");
    }

    #[test]
    fn seq_gap() {
        let mut fx = Fx::new();
        let mut body = fx.body(
            PrincipalEventKind::AddKey,
            &fx.root.clone(),
            &key(2),
            Vec::new(),
        );
        body.seq = 2;
        fx.push_body(body, &fx.root.clone(), &key(2));
        assert_eq!(code(&fx.record()), "principal_record_seq_gap");
    }

    #[test]
    fn broken_chain() {
        let mut fx = Fx::new();
        let mut body = fx.body(
            PrincipalEventKind::AddKey,
            &fx.root.clone(),
            &key(2),
            Vec::new(),
        );
        body.previous = format!("sha256:{}", "00".repeat(32));
        fx.push_body(body, &fx.root.clone(), &key(2));
        assert_eq!(code(&fx.record()), "principal_record_broken_chain");

        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &key(2));
        let mut body = fx.body(
            PrincipalEventKind::AddKey,
            &fx.root.clone(),
            &key(3),
            Vec::new(),
        );
        body.previous = fx.inception.clone();
        fx.push_body(body, &fx.root.clone(), &key(3));
        assert_eq!(code(&fx.record()), "principal_record_broken_chain");
    }

    #[test]
    fn fork_is_a_duplicate_seq() {
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &key(2));
        let first = fx.events[0].clone();
        fx.events.clear();
        fx.add(&fx.root.clone(), &key(3));
        fx.events.push(first);
        let refusal = fx.record().verify().unwrap_err();
        assert_eq!(refusal, PrincipalRecordRefusal::Fork { seq: 1 });
        assert_eq!(refusal.code(), "principal_record_fork");
    }

    #[test]
    fn an_add_key_custody_round_trips_and_is_covered_by_the_digest() {
        let a = key(2);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.custody = Some(KeyCustody::HardwareStore);
        let file_digest = {
            let mut file = body.clone();
            file.custody = Some(KeyCustody::File);
            file.digest().unwrap()
        };
        assert_ne!(body.digest().unwrap(), file_digest);
        fx.push_body(body, &fx.root.clone(), &a);
        let text = serde_json::to_string(&fx.events[0]).unwrap();
        assert!(text.contains(r#""custody":"hardware_store""#), "{text}");
        let back: SignedPrincipalEvent = serde_json::from_str(&text).unwrap();
        assert_eq!(back, fx.events[0]);
        assert_eq!(back.body.custody, Some(KeyCustody::HardwareStore));
        fx.verified();

        // The custody changed after signing does not verify.
        fx.events[0].body.custody = Some(KeyCustody::File);
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
    }

    #[test]
    fn an_add_key_without_custody_or_with_an_unknown_one_is_refused_typed() {
        let a = key(2);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.custody = None;
        fx.push_body(body, &fx.root.clone(), &a);
        let refusal = fx.record().verify().unwrap_err();
        assert_eq!(refusal, PrincipalRecordRefusal::CustodyMissing { seq: 1 });
        assert_eq!(refusal.code(), "principal_record_custody_missing");

        let unknown: KeyCustody = serde_json::from_str(r#""smart_card""#).unwrap();
        assert_eq!(unknown, KeyCustody::Unknown);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.custody = Some(unknown);
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_custody_unknown");
    }

    #[test]
    fn only_add_key_takes_a_custody() {
        let a = key(2);
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        let mut body = fx.body(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        body.custody = Some(KeyCustody::File);
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_malformed");
    }

    #[test]
    fn bad_signature() {
        let a = key(2);
        // Signed by the wrong key.
        let mut fx = Fx::new();
        let body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        fx.push_body(body, &key(8), &a);
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
        // The subject signature is missing.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.events[0].subject_signature = None;
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
        // The subject signature is by another key.
        let mut fx = Fx::new();
        let body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        fx.push_body(body, &fx.root.clone(), &key(8));
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
        // The signer public key does not hash to the signer.
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.signer_public = public(&key(8));
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
        // The subject public key does not hash to the subject.
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject_public = Some(public(&key(8)));
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
        // A body edited after signing.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.events[0].body.subject = fp(&key(8));
        assert_eq!(code(&fx.record()), "principal_record_bad_signature");
    }

    #[test]
    fn signer_not_active() {
        let (a, b, c) = (key(2), key(3), key(4));
        // A key the record never added.
        let mut fx = Fx::new();
        fx.add(&a, &b);
        assert_eq!(code(&fx.record()), "principal_record_signer_not_active");
        // A retired key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.add(&a, &b);
        assert_eq!(code(&fx.record()), "principal_record_signer_not_active");
        // A revoked key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.add(&fx.root.clone(), &c);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.add(&a, &b);
        assert_eq!(code(&fx.record()), "principal_record_signer_not_active");
    }

    #[test]
    fn self_event() {
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &key(2));
        fx.push(PrincipalEventKind::RetireKey, &key(2), &key(2), Vec::new());
        assert_eq!(code(&fx.record()), "principal_record_self_event");
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &fx.root.clone());
        assert_eq!(code(&fx.record()), "principal_record_self_event");
    }

    #[test]
    fn key_already_present() {
        let a = key(2);
        // The root.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.add(&a, &fx.root.clone());
        assert_eq!(code(&fx.record()), "principal_record_key_already_present");
        // An active key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.add(&fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_key_already_present");
        // A retired key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.add(&fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_key_already_present");
    }

    #[test]
    fn subject_not_eligible() {
        let (a, b) = (key(2), key(3));
        let eligible = "principal_record_subject_not_eligible";
        // Retire a key the record never added.
        let mut fx = Fx::new();
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        assert_eq!(code(&fx.record()), eligible);
        // Revoke a key the record never added.
        let mut fx = Fx::new();
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        assert_eq!(code(&fx.record()), eligible);
        // Retire a revoked key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        assert_eq!(code(&fx.record()), eligible);
        // Revoke a revoked key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        assert_eq!(code(&fx.record()), eligible);
        // Retire a retired key.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        assert_eq!(code(&fx.record()), eligible);
        // Revoking a retired key is allowed.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.add(&fx.root.clone(), &b);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.push(PrincipalEventKind::RevokeKey, &b, &a, Vec::new());
        assert_eq!(
            fx.verified().key_state(&fp(&a)),
            Some(PrincipalKeyState::Revoked)
        );
    }

    #[test]
    fn vouch_subject_not_revoked() {
        let a = key(2);
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::Vouch,
            &fx.root.clone(),
            &a,
            vec![statement(1)],
        );
        assert_eq!(
            code(&fx.record()),
            "principal_record_vouch_subject_not_revoked"
        );
        let mut fx = Fx::new();
        fx.push(
            PrincipalEventKind::Vouch,
            &fx.root.clone(),
            &a,
            vec![statement(1)],
        );
        assert_eq!(
            code(&fx.record()),
            "principal_record_vouch_subject_not_revoked"
        );
    }

    #[test]
    fn malformed() {
        let a = key(2);
        let malformed = "principal_record_malformed";
        // Vouched unsorted.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        let mut pair = vec![statement(1), statement(2)];
        pair.sort();
        pair.reverse();
        fx.push(PrincipalEventKind::RevokeKey, &fx.root.clone(), &a, pair);
        assert_eq!(code(&fx.record()), malformed);
        // Vouched duplicated.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            vec![statement(1), statement(1)],
        );
        assert_eq!(code(&fx.record()), malformed);
        // Vouched entry is tagged but not hex.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            vec!["sha256:zz".into()],
        );
        assert_eq!(code(&fx.record()), "digest_malformed");
        // add_key without subject_public.
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject_public = None;
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), malformed);
        // retire_key with subject_public.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        let mut body = fx.body(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        body.subject_public = Some(public(&a));
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), malformed);
        // retire_key and add_key with a vouched list.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            vec![statement(1)],
        );
        assert_eq!(code(&fx.record()), malformed);
        let mut fx = Fx::new();
        fx.push(
            PrincipalEventKind::AddKey,
            &fx.root.clone(),
            &a,
            vec![statement(1)],
        );
        assert_eq!(code(&fx.record()), malformed);
        // vouch with an empty list.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.push(PrincipalEventKind::Vouch, &fx.root.clone(), &a, Vec::new());
        assert_eq!(code(&fx.record()), malformed);
        // previous is tagged but not hex.
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.previous = "sha256:not-a-digest".into();
        fx.push_body(body, &fx.root.clone(), &a);
        // A badly written `previous` is refused before the chain is read.
        assert_eq!(code(&fx.record()), "digest_malformed");
        // subject is not an fp.
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject = "fp:zz".into();
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), malformed);
        // Unknown schema.
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.schema = "ryeos/principal-event/v3".into();
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), malformed);
        // subject_signature on a kind that takes none.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        fx.events[1].subject_signature = Some(fx.events[1].signature.clone());
        assert_eq!(code(&fx.record()), malformed);
    }

    #[test]
    fn too_large() {
        let large = "principal_record_too_large";
        let a = key(2);
        // Too many events.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        let mut record = fx.record();
        record.events = vec![record.events[0].clone(); MAX_PRINCIPAL_EVENTS + 1];
        assert_eq!(code(&record), large);
        // Too many vouched digests in total, each event within its size.
        let digests: Vec<String> = (0..1026u16).map(tagged_digest).collect();
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        for chunk in digests.chunks(513) {
            fx.push(
                PrincipalEventKind::RevokeKey,
                &fx.root.clone(),
                &a,
                sorted(chunk.to_vec()),
            );
        }
        assert_eq!(code(&fx.record()), large);
        // One event over 64 KiB (1000 tagged digests of 71 characters).
        let digests: Vec<String> = (0..1000u16).map(tagged_digest).collect();
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            sorted(digests),
        );
        assert_eq!(code(&fx.record()), large);
    }

    #[test]
    fn vouching_and_standing() {
        let (a, b, c, d) = (key(2), key(3), key(4), key(5));
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.add(&fx.root.clone(), &b);
        fx.add(&fx.root.clone(), &c);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &b,
            Vec::new(),
        );
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &c,
            vec![statement(1)],
        );
        fx.push(
            PrincipalEventKind::Vouch,
            &fx.root.clone(),
            &c,
            vec![statement(2)],
        );
        let verified = fx.verified();
        let accepted = PrincipalStanding::Accepted;
        assert_eq!(
            verified.statement_standing(&fp(&a), &statement(9)),
            accepted
        );
        assert_eq!(
            verified.statement_standing(&fp(&b), &statement(9)),
            accepted
        );
        assert_eq!(
            verified.statement_standing(&fp(&c), &statement(1)),
            accepted
        );
        assert_eq!(
            verified.statement_standing(&fp(&c), &statement(2)),
            accepted
        );
        assert_eq!(
            verified.statement_standing(&fp(&c), &statement(3)),
            PrincipalStanding::Refused {
                code: "principal_key_revoked"
            }
        );
        assert_eq!(
            verified.statement_standing(&fp(&d), &statement(1)),
            PrincipalStanding::Refused {
                code: "principal_key_not_in_record"
            }
        );
        assert!(verified.is_vouched(&fp(&c), &statement(1)));
        assert!(verified.is_vouched(&fp(&c), &statement(2)));
        assert!(!verified.is_vouched(&fp(&c), &statement(3)));
        // A vouch for another key's subject does not carry over.
        assert!(!verified.is_vouched(&fp(&a), &statement(1)));
    }

    #[test]
    fn compare_heads_extends_same_and_fork() {
        let (a, b) = (key(2), key(3));
        let mut base = Fx::new();
        base.add(&base.root.clone(), &a);
        let old = base.verified();

        assert_eq!(
            compare_principal_heads(&old, &old),
            PrincipalHeadRelation::Same
        );

        let mut longer = Fx::new();
        longer.events = base.events.clone();
        longer.add(&a, &b);
        let new = longer.verified();
        assert_eq!(
            compare_principal_heads(&old, &new),
            PrincipalHeadRelation::Extends
        );
        assert_eq!(
            compare_principal_heads(&new, &old),
            PrincipalHeadRelation::Behind
        );

        let mut forked = Fx::new();
        forked.add(&forked.root.clone(), &b);
        forked.add(&b, &a);
        let other = forked.verified();
        assert_eq!(
            compare_principal_heads(&old, &other),
            PrincipalHeadRelation::Fork { seq: 1 }
        );

        let mut late_fork = Fx::new();
        late_fork.events = base.events.clone();
        late_fork.add(&late_fork.root.clone(), &b);
        let late = late_fork.verified();
        assert_eq!(
            compare_principal_heads(&new, &late),
            PrincipalHeadRelation::Fork { seq: 2 }
        );

        // An empty record is extended by any record of the same principal.
        let empty = Fx::new().verified();
        assert_eq!(
            compare_principal_heads(&empty, &old),
            PrincipalHeadRelation::Extends
        );
    }

    /// The P-256 base point, uncompressed and tagged: a valid P-256 key.
    fn p256_tagged() -> String {
        const GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        let bytes: Vec<u8> = (0..GENERATOR.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&GENERATOR[i..i + 2], 16).unwrap())
            .collect();
        format!(
            "p256:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        )
    }

    fn untagged(key: &Ed25519SigningKey) -> String {
        base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
    }

    #[test]
    fn tagging_keeps_every_fingerprint_and_the_principal_id() {
        for byte in [1u8, 2, 7, 200] {
            let signing = key(byte);
            let parsed = record_key(
                lillux::crypto::KEY_ROLES,
                lillux::crypto::role::PRINCIPAL_KEY,
                "root_public",
                &public(&signing),
            )
            .unwrap();
            assert_eq!(
                parsed.fingerprint().to_hex(),
                lillux::signature::compute_fingerprint(&signing.verifying_key())
            );
            assert_eq!(parsed.raw_bytes(), signing.verifying_key().as_bytes());
            let before = PrincipalId::solo(&fp(&signing)).unwrap();
            let after =
                PrincipalId::solo(&format!("fp:{}", parsed.fingerprint().to_hex())).unwrap();
            assert_eq!(before, after);
        }
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &key(2));
        assert_eq!(
            fx.verified().principal().as_text(),
            PrincipalId::solo(&fp(&key(1))).unwrap().as_text()
        );
    }

    #[test]
    fn an_untagged_key_is_refused_typed_without_reading_its_length() {
        let a = key(2);
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        let mut record = fx.record();
        record.root_public = untagged(&fx.root);
        assert_eq!(code(&record), "principal_record_key_untagged");
        assert!(matches!(
            record.verify(),
            Err(PrincipalRecordRefusal::KeyUntagged {
                field: "root_public"
            })
        ));
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.signer_public = untagged(&fx.root);
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_key_untagged");
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject_public = Some(untagged(&a));
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_key_untagged");
    }

    #[test]
    fn a_p256_key_is_refused_at_inception_and_add_key_today() {
        let a = key(2);
        let mut record = Fx::new().record();
        record.root_public = p256_tagged();
        match record.verify() {
            Err(PrincipalRecordRefusal::KeyNotAdmitted { field, refusal }) => {
                assert_eq!(field, "root_public");
                assert_eq!(refusal.role, lillux::crypto::role::OPERATOR);
                assert_eq!(refusal.code(), "key_algorithm_not_admitted_for_role");
            }
            other => panic!("unexpected {other:?}"),
        }
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject_public = Some(p256_tagged());
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "key_algorithm_not_admitted_for_role");
    }

    #[test]
    fn a_retired_v1_event_is_refused_typed() {
        let a = key(2);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.schema = "ryeos/principal-event/v1".to_owned();
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "principal_record_schema_retired");
        assert_eq!(PRINCIPAL_EVENT_SCHEMA, "ryeos/principal-event/v2");
    }

    #[test]
    fn an_untagged_previous_is_refused_typed() {
        let a = key(2);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.previous = fx.inception.strip_prefix("sha256:").unwrap().to_owned();
        fx.push_body(body, &fx.root.clone(), &a);
        let refused = fx.record().verify().unwrap_err();
        assert_eq!(refused.code(), "principal_record_digest_untagged");
        assert!(matches!(
            refused,
            PrincipalRecordRefusal::DigestUntagged { field: "previous" }
        ));
    }

    #[test]
    fn an_unknown_digest_tag_is_refused_typed() {
        let a = key(2);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.previous = format!("sha512:{}", "a".repeat(128));
        fx.push_body(body, &fx.root.clone(), &a);
        assert_eq!(code(&fx.record()), "digest_algorithm_unknown");

        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            vec![format!("md5:{}", "a".repeat(32))],
        );
        assert_eq!(code(&fx.record()), "digest_algorithm_unknown");

        // An untagged vouched entry is refused the same way as previous.
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            vec![bare_statement(1)],
        );
        assert_eq!(code(&fx.record()), "principal_record_digest_untagged");
    }

    #[test]
    fn a_tagged_vouch_stands_for_a_bare_digest_by_value() {
        let a = key(2);
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &a,
            vec![statement(1)],
        );
        let verified = fx.verified();
        assert!(verified.is_vouched(&fp(&a), &bare_statement(1)));
        assert!(verified.is_vouched(&fp(&a), &statement(1)));
        assert!(!verified.is_vouched(&fp(&a), &bare_statement(2)));
        assert!(!verified.is_vouched(&fp(&a), "not a digest"));
        assert_eq!(
            verified.statement_standing(&fp(&a), &bare_statement(1)),
            PrincipalStanding::Accepted
        );
        assert_eq!(
            verified.statement_standing(&fp(&a), &bare_statement(2)),
            PrincipalStanding::Refused {
                code: "principal_key_revoked"
            }
        );
    }

    /// The exact serialized key set of `value`, sorted.
    fn key_set<T: Serialize>(value: &T) -> Vec<String> {
        let json = serde_json::to_value(value).unwrap();
        let mut keys: Vec<String> = json.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    }

    fn sorted_names(names: &[&str]) -> Vec<String> {
        let mut keys: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        keys.sort();
        keys
    }

    // A key's authority lives in the role table and in grants, never in the
    // record: a record names keys and their history, and carries no purpose,
    // role or permission field. Each pin below is an exact-set equality, so
    // planting such a field turns it red.

    #[test]
    fn an_add_key_event_body_has_exactly_these_fields() {
        let mut fx = Fx::new();
        let body = fx.body(
            PrincipalEventKind::AddKey,
            &fx.root.clone(),
            &key(2),
            Vec::new(),
        );
        assert_eq!(
            key_set(&body),
            sorted_names(&[
                "schema",
                "principal",
                "seq",
                "previous",
                "kind",
                "subject",
                "subject_public",
                "custody",
                "signer",
                "signer_public",
            ])
        );
        fx.push_body(body, &fx.root.clone(), &key(2));
    }

    #[test]
    fn a_retire_key_event_body_has_exactly_these_fields() {
        let fx = Fx::new();
        let body = fx.body(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &key(2),
            Vec::new(),
        );
        assert_eq!(
            key_set(&body),
            sorted_names(&[
                "schema",
                "principal",
                "seq",
                "previous",
                "kind",
                "subject",
                "signer",
                "signer_public",
            ])
        );
    }

    #[test]
    fn a_revoke_key_event_body_has_exactly_these_fields() {
        let fx = Fx::new();
        let body = fx.body(
            PrincipalEventKind::RevokeKey,
            &fx.root.clone(),
            &key(2),
            vec![statement(1)],
        );
        assert_eq!(
            key_set(&body),
            sorted_names(&[
                "schema",
                "principal",
                "seq",
                "previous",
                "kind",
                "subject",
                "vouched",
                "signer",
                "signer_public",
            ])
        );
    }

    #[test]
    fn a_vouch_event_body_has_exactly_these_fields() {
        let fx = Fx::new();
        let body = fx.body(
            PrincipalEventKind::Vouch,
            &fx.root.clone(),
            &key(2),
            vec![statement(1)],
        );
        assert_eq!(
            key_set(&body),
            sorted_names(&[
                "schema",
                "principal",
                "seq",
                "previous",
                "kind",
                "subject",
                "vouched",
                "signer",
                "signer_public",
            ])
        );
    }

    #[test]
    fn a_signed_event_and_a_record_have_exactly_these_fields() {
        let a = key(2);
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        fx.push(
            PrincipalEventKind::RetireKey,
            &fx.root.clone(),
            &a,
            Vec::new(),
        );
        assert_eq!(
            key_set(&fx.events[0]),
            sorted_names(&["body", "signature", "subject_signature"])
        );
        assert_eq!(key_set(&fx.events[1]), sorted_names(&["body", "signature"]));
        assert_eq!(
            key_set(&fx.record()),
            sorted_names(&["principal", "root_public", "inception", "events"])
        );
    }

    /// A table that admits P-256 for the principal-key row, as an admitting
    /// row would.
    const PLANTED: &[lillux::crypto::KeyRoleEntry] = &[
        lillux::crypto::KeyRoleEntry {
            role: lillux::crypto::role::OPERATOR,
            admitted: &[lillux::crypto::KeyAlgorithm::Ed25519],
            person_held: false,
        },
        lillux::crypto::KeyRoleEntry {
            role: lillux::crypto::role::PRINCIPAL_KEY,
            admitted: &[
                lillux::crypto::KeyAlgorithm::Ed25519,
                lillux::crypto::KeyAlgorithm::P256,
            ],
            person_held: true,
        },
    ];

    #[test]
    fn the_role_comes_from_the_records_owner() {
        let a = key(2);
        let mut member = Fx::new();
        member.add(&member.root.clone(), &a);
        let member = member.record();
        let none = PrincipalOwnerFacts::default();
        assert_eq!(member.key_role(None), lillux::crypto::role::OPERATOR);
        assert_eq!(
            member.key_role(Some(&none)),
            lillux::crypto::role::PRINCIPAL_KEY
        );
        // The operator's own principal.
        let operator = PrincipalOwnerFacts::from_operator_fingerprints([fp(&key(1))]);
        assert_eq!(
            member.key_role(Some(&operator)),
            lillux::crypto::role::OPERATOR
        );
        // A record holding an operator key in any event.
        let holder = PrincipalOwnerFacts::from_operator_fingerprints([
            lillux::signature::compute_fingerprint(&a.verifying_key()),
        ]);
        assert_eq!(
            member.key_role(Some(&holder)),
            lillux::crypto::role::OPERATOR
        );
        member.verify_owned(&none).unwrap();
        member.verify_owned(&operator).unwrap();
    }

    #[test]
    fn a_p256_add_key_to_the_operators_record_is_refused_even_when_principal_keys_admit_it() {
        let a = key(2);
        let mut fx = Fx::new();
        let mut body = fx.body(PrincipalEventKind::AddKey, &fx.root.clone(), &a, Vec::new());
        body.subject_public = Some(p256_tagged());
        fx.push_body(body, &fx.root.clone(), &a);
        let record = fx.record();
        let operator = PrincipalOwnerFacts::from_operator_fingerprints([fp(&key(1))]);
        match record.verify_judged(PLANTED, Some(&operator)) {
            Err(PrincipalRecordRefusal::KeyNotAdmitted { field, refusal }) => {
                assert_eq!(field, "subject_public");
                assert_eq!(refusal.role, lillux::crypto::role::OPERATOR);
            }
            other => panic!("unexpected {other:?}"),
        }
        // A member's record under the same planted table gets past the role
        // check: the P-256 key is admitted and only its fingerprint, which is
        // not the subject's, refuses it.
        let member = PrincipalOwnerFacts::default();
        assert_eq!(
            record
                .verify_judged(PLANTED, Some(&member))
                .unwrap_err()
                .code(),
            "principal_record_bad_signature"
        );
    }

    #[test]
    fn an_unknown_event_kind_is_refused_typed() {
        let a = key(2);
        let mut fx = Fx::new();
        fx.add(&fx.root.clone(), &a);
        let text = serde_json::to_string(&fx.record())
            .unwrap()
            .replace("\"kind\":\"add_key\"", "\"kind\":\"recover_key\"");
        assert!(text.contains("recover_key"));
        let record: PrincipalRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(record.events[0].body.kind, PrincipalEventKind::Unknown);
        assert_eq!(code(&record), "principal_record_event_kind_unknown");
    }

    /// A record with only its root key and no inception: the root key is read
    /// (and judged under the owner's row) before the inception is looked at,
    /// so a P-256 root shows the row choice alone.
    fn p256_root_record() -> (PrincipalRecord, String) {
        let root = record_key(
            PLANTED,
            lillux::crypto::role::PRINCIPAL_KEY,
            "root_public",
            &p256_tagged(),
        )
        .unwrap();
        let fingerprint = root.fingerprint().to_hex();
        let principal = PrincipalId::solo(&format!("fp:{fingerprint}"))
            .unwrap()
            .as_text();
        (
            PrincipalRecord {
                principal,
                root_public: p256_tagged(),
                inception: None,
                events: Vec::new(),
            },
            fingerprint,
        )
    }

    #[test]
    fn under_a_table_admitting_p256_for_principal_keys_a_members_root_key_is_admitted_and_the_operators_is_not()
     {
        let (record, fingerprint) = p256_root_record();
        let member = PrincipalOwnerFacts::default();
        // The member's root key is admitted; the record stops only at its
        // missing inception.
        assert_eq!(
            record
                .verify_judged(PLANTED, Some(&member))
                .unwrap_err()
                .code(),
            "principal_record_inception_missing"
        );
        let operator = PrincipalOwnerFacts::from_operator_fingerprints([fingerprint]);
        match record.verify_judged(PLANTED, Some(&operator)) {
            Err(PrincipalRecordRefusal::KeyNotAdmitted { field, refusal }) => {
                assert_eq!(field, "root_public");
                assert_eq!(refusal.role, lillux::crypto::role::OPERATOR);
            }
            other => panic!("unexpected {other:?}"),
        }
        // The shipped table admits neither today.
        assert!(record.verify_owned(&member).is_err());
    }
}
