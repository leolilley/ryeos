//! The init completion's successor chain.
//!
//! A completion pins what a node's registrations are. A running node accepts
//! a different set only as a successor: a completion that names the digest of
//! the one it replaces, changes the registration of exactly the bundle an
//! operator-signed live apply request names, and is signed by the node under
//! that request. Nothing else may advance the pin, and a successor is accepted
//! at most once.
//!
//! The chain is kept as a directory of whole completion documents beside the
//! head record (`init-completion.json`), the root first. Boot walks it from
//! the root completion it would accept alone, so one record family and one
//! seal are kept: a successor is a completion. The head record is written
//! last, so it is the commit point; a link file beyond the head is an
//! unpublished tail and is set aside, never read as authority.
//!
//! This module judges documents and files. It never signs, never applies a
//! request and never touches the running registry: the delivery that writes a
//! successor calls [`check_successor`] and [`write_successor`] under the
//! install lock.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the live delivery that writes a successor lands with R-91; boot reads the chain today"
    )
)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use lillux::crypto::PublicKey;
use serde::Deserialize;
use serde_json::Value;

use crate::apply_authority::{self, Acceptance, Authority};
use crate::init::reissue_completion::REISSUE_OPERATION;
use crate::init::update_proof::{
    GrantPosition, ProofRefusal, SetRule, UpdateProof, VerifiedUpdateProof, verify_proof,
};
use crate::offline_operation::applied_update;
use crate::offline_operation::bundle_apply::{
    ApplyMode, BundleApplyStagedArguments, bundle_set_after,
};
use crate::offline_operation::contract::SignedRequest;
use crate::offline_operation::facts::FACT_INIT_COMPLETION;
use ryeos_node_runtime::authority_log::position::PositionRefusal;

/// The only operation whose request may authorize a successor.
pub(super) const SUCCESSOR_OPERATION: &str = "node.bundle.apply-staged";

/// The directory of chain links, beside the head record.
const CHAIN_DIRECTORY: &str = "completion-chain";

/// Where the links of a chain that a later root ended are set aside.
const ENDED_DIRECTORY: &str = "completion-chain-ended";

/// Where link files that were written but never published are set aside. A
/// sibling of the chain directory: the chain directory holds only link files,
/// and the boot read refuses any other name in it.
const UNPUBLISHED_DIRECTORY: &str = "completion-chain-unpublished";

/// A link file is `<sequence>-<digest>.json`: the root is sequence 0.
const MAX_LINKS: u64 = 4096;

/// A refusal with a stable code. The text starts with the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainRefusal {
    code: &'static str,
    detail: String,
}

impl ChainRefusal {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub(crate) fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for ChainRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for ChainRefusal {}

/// `sha256:<hex>`, the form a new format writes a digest in.
pub(super) fn tagged(hex: &str) -> String {
    format!("sha256:{hex}")
}

/// The one place a tagged digest is read back to its hex digits.
fn untagged(value: &str) -> Option<&str> {
    let hex = value.strip_prefix("sha256:")?;
    crate::offline_operation::contract::is_digest(hex).then_some(hex)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LooseDocument {
    body: Value,
    #[serde(default)]
    request: Option<SignedRequest>,
    #[serde(default)]
    update_proof: Option<UpdateProof>,
    signature: String,
    #[serde(default)]
    node_seal: Option<String>,
}

/// One completion document as the chain reads it: only what chaining judges.
/// The strict typed read of the document stays with
/// `verify_init_completion`, which every head still passes.
#[derive(Debug, Clone)]
pub(super) struct Link {
    pub(super) bytes: Vec<u8>,
    /// Hex digest of `bytes`, the digest every fact and file name uses.
    pub(super) digest: String,
    previous: Option<String>,
    registrations: BTreeMap<String, String>,
    /// The body without the fields a successor may change.
    fixed: Value,
    /// The active-selection digest the body pins, apart from `fixed` because
    /// a bundle-set update changes it and nothing else may.
    selection: Option<String>,
    authority: Authority,
    request: Option<SignedRequest>,
    update_proof: Option<UpdateProof>,
    signature: String,
    /// The node's seal over the body, which a key-signed root carries.
    node_seal: Option<String>,
    canonical: Vec<u8>,
}

impl Link {
    pub(super) fn parse(bytes: Vec<u8>) -> Result<Self> {
        let document: LooseDocument =
            serde_json::from_slice(&bytes).context("completion link is not a completion")?;
        let mut body = document.body;
        let object = body
            .as_object_mut()
            .context("completion link body is not an object")?;
        let canonical = lillux::canonical_json(&Value::Object(object.clone()))?.into_bytes();
        let registrations: BTreeMap<String, String> = serde_json::from_value(
            object
                .remove("registration_digests")
                .context("completion link has no registration digests")?,
        )?;
        let selection: Option<String> = object
            .remove("active_selection_digest")
            .map(serde_json::from_value)
            .transpose()?;
        let authority: Authority = serde_json::from_value(
            object
                .remove("authority")
                .context("completion link has no authority")?,
        )?;
        let previous: Option<String> = serde_json::from_value(
            object
                .remove("previous_completion_digest")
                .context("completion link has no previous_completion_digest")?,
        )?;
        Ok(Self {
            digest: lillux::sha256_hex(&bytes),
            bytes,
            previous,
            registrations,
            fixed: body,
            selection,
            authority,
            request: document.request,
            update_proof: document.update_proof,
            signature: document.signature,
            node_seal: document.node_seal,
            canonical,
        })
    }

    pub(super) fn is_root(&self) -> bool {
        self.previous.is_none()
    }
}

/// What the verifier holds: the node's key, the operator keys it knows, and
/// what the ledger says of a request.
pub(super) struct Verifier<'a> {
    pub(super) node_key: &'a PublicKey,
    pub(super) operator_key: &'a dyn Fn(&str) -> Result<PublicKey>,
    /// The operations whose request may authorize a root completion: the
    /// chain's root is judged exactly as a completion with no chain is.
    pub(super) root_operations: &'a [&'a str],
    /// Whether a recorded authority-log position holds the signer's grant
    /// digest, judged by what the log still holds. No ledger is read.
    pub(super) position:
        &'a dyn Fn(&GrantPosition, &str) -> std::result::Result<(), PositionRefusal>,
}

/// What the offline-operation ledger holds about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Receipt {
    /// An applied receipt for the request exists; it names this successor
    /// digest (hex).
    Names(String),
    /// No receipt for the request is retained, and none was dropped by the
    /// ledger's retention.
    Absent,
    /// The ledger has dropped receipts older than its oldest retained one,
    /// so absence proves nothing. The embedded request still verifies.
    Dropped,
}

/// Judge `candidate` as the successor of `pinned`. Every refusal changes
/// nothing. `consumed` says whether the ledger already holds a receipt for the
/// request digest it is given.
pub(super) fn check_successor(
    pinned: &Link,
    candidate: &Link,
    verifier: &Verifier<'_>,
    consumed: &dyn Fn(&str) -> Result<bool>,
) -> std::result::Result<BundleApplyStagedArguments, ChainRefusal> {
    judge_link(pinned, candidate, verifier)?;
    let request = candidate
        .request
        .as_ref()
        .expect("judge_link requires the request");
    let digest = request.digest().map_err(|error| {
        ChainRefusal::new("completion_successor_request_invalid", error.to_string())
    })?;
    let spent = consumed(&digest).map_err(|error| {
        ChainRefusal::new("completion_successor_ledger_unreadable", error.to_string())
    })?;
    if spent {
        return Err(ChainRefusal::new(
            "completion_successor_consumed",
            "the apply request already has a receipt: an operation is consumed once",
        ));
    }
    parse_arguments(request)
}

fn parse_arguments(
    request: &SignedRequest,
) -> std::result::Result<BundleApplyStagedArguments, ChainRefusal> {
    serde_json::from_value(request.body.arguments.clone()).map_err(|error| {
        ChainRefusal::new(
            "completion_successor_request_invalid",
            format!("the apply request's arguments do not parse: {error}"),
        )
    })
}

/// Every check of one link against its predecessor except the ledger's.
fn judge_link(
    pred: &Link,
    link: &Link,
    verifier: &Verifier<'_>,
) -> std::result::Result<(), ChainRefusal> {
    let Some(previous) = link.previous.as_deref() else {
        return Err(ChainRefusal::new(
            "completion_chain_foreign_root",
            "a root completion cannot stand as a successor",
        ));
    };
    let Some(previous_hex) = untagged(previous) else {
        return Err(ChainRefusal::new(
            "completion_chain_broken",
            "previous_completion_digest is not a `sha256:<hex>` digest",
        ));
    };
    if previous_hex != pred.digest {
        return Err(ChainRefusal::new(
            "completion_successor_stale",
            "the successor does not name the completion the node pins now",
        ));
    }
    if link.fixed != pred.fixed {
        return Err(ChainRefusal::new(
            "completion_successor_changed_field",
            "a successor differs only in registration digests; another field of the body changed",
        ));
    }
    if !matches!(link.authority, Authority::NodeUnderRequest { .. }) {
        return Err(ChainRefusal::new(
            "completion_successor_request_missing",
            "a successor is signed by the node under an operator-signed apply request, never alone or by the operator's key directly",
        ));
    }
    let Some(request) = link.request.as_ref() else {
        return Err(ChainRefusal::new(
            "completion_successor_request_missing",
            "the successor carries no apply request",
        ));
    };
    let Some(entry) = SUCCESSORS
        .iter()
        .find(|entry| entry.operation == request.body.operation)
    else {
        return Err(ChainRefusal::new(
            "completion_successor_request_invalid",
            format!(
                "the authorizing request names operation `{}`, which is not one that authorizes a successor",
                request.body.operation
            ),
        ));
    };
    match (entry.changes_selection, link.selection.is_some()) {
        (false, _) if link.selection != pred.selection => {
            return Err(ChainRefusal::new(
                "completion_successor_changed_field",
                "only a bundle-set update changes the active-selection digest the completion pins",
            ));
        }
        (true, false) => {
            return Err(ChainRefusal::new(
                "completion_successor_selection_unpinned",
                "a bundle-set update's successor pins the active selection it activates",
            ));
        }
        _ => {}
    }
    match entry.check {
        SuccessorCheck::KeySigned(check) => {
            refuse_proof_fields(link)?;
            check(pred, link, request, verifier)
        }
        SuccessorCheck::Receipted(check) => {
            let proof = verified_proof(entry.operation, entry.set_rule, link, request, verifier)?;
            check(pred, link, request, &proof, verifier)
        }
    }
}

/// A document that is not an update successor carries neither proof field: it
/// is refused, never ignored.
fn refuse_proof_fields(link: &Link) -> std::result::Result<(), ChainRefusal> {
    let digest = match &link.authority {
        Authority::NodeUnderRequest { proof_digest, .. } => proof_digest.is_some(),
        _ => false,
    };
    if link.update_proof.is_some() || digest {
        return Err(ChainRefusal::new(
            "completion_successor_proof_unexpected",
            "the completion document carries `update_proof` or `authority.proof_digest`, which only a successor that stands on a proof may",
        ));
    }
    Ok(())
}

/// The proof an update successor carries, checked with no ledger.
fn verified_proof(
    operation: &str,
    set_rule: SetRule,
    link: &Link,
    request: &SignedRequest,
    verifier: &Verifier<'_>,
) -> std::result::Result<VerifiedUpdateProof, ChainRefusal> {
    let digest = match &link.authority {
        Authority::NodeUnderRequest { proof_digest, .. } => proof_digest.as_deref(),
        _ => None,
    };
    let (Some(proof), Some(digest)) = (link.update_proof.as_ref(), digest) else {
        return Err(ChainRefusal::new(
            "completion_successor_proof_missing",
            "a bundle-set update successor carries `update_proof` and `authority.proof_digest`, and this one lacks one or both",
        ));
    };
    let canonical = proof.digest().map_err(|error| {
        ChainRefusal::new("completion_successor_proof_digest", error.to_string())
    })?;
    if canonical != digest {
        return Err(ChainRefusal::new(
            "completion_successor_proof_digest",
            "`authority.proof_digest` is not the digest of the canonical `update_proof`",
        ));
    }
    verify_proof(
        operation,
        set_rule,
        request,
        proof,
        verifier.node_key,
        &link.registrations,
        verifier.position,
    )
    .map_err(|refusal| proof_refusal(&refusal))
}

fn proof_refusal(refusal: &ProofRefusal) -> ChainRefusal {
    let code = match refusal {
        ProofRefusal::SignerKey
        | ProofRefusal::RequestSignature
        | ProofRefusal::RequestNotAnUpdateForThisNode => "completion_successor_request_invalid",
        ProofRefusal::PreparedSignature | ProofRefusal::PreparedRequest => {
            "completion_successor_prepared_invalid"
        }
        ProofRefusal::PreparedSet | ProofRefusal::Registrations => {
            "completion_successor_set_mismatch"
        }
        ProofRefusal::GrantDigestMissing | ProofRefusal::Position(_) => {
            "completion_successor_grant_unrecorded"
        }
    };
    ChainRefusal::new(code, refusal.to_string())
}

/// How one successor operation is judged. A receipted check cannot be called
/// without the proof the shared check returns.
enum SuccessorCheck {
    /// The operator's own first key signed the request. Kept as it was until
    /// the removal piece.
    KeySigned(
        fn(&Link, &Link, &SignedRequest, &Verifier<'_>) -> std::result::Result<(), ChainRefusal>,
    ),
    /// An applied request stands behind the successor: its receipt names this
    /// successor, and the signer's own key verified the request.
    Receipted(
        fn(
            &Link,
            &Link,
            &SignedRequest,
            &VerifiedUpdateProof,
            &Verifier<'_>,
        ) -> std::result::Result<(), ChainRefusal>,
    ),
}

struct Successor {
    operation: &'static str,
    check: SuccessorCheck,
    /// Whether the successor pins an active selection of its own. Only a
    /// bundle-set update does; every other successor holds its predecessor's.
    changes_selection: bool,
    /// What the entry's proof says about the bundle set: the update names the
    /// set its request signed; the others name none.
    set_rule: SetRule,
}

/// Whether the successor for `operation` stands on its own proof, so boot
/// reads no ledger for it and a rotated receipt cannot stop the node.
fn stands_on_proof(operation: &str) -> bool {
    SUCCESSORS.iter().any(|entry| {
        entry.operation == operation && matches!(entry.check, SuccessorCheck::Receipted(_))
    })
}

/// The one list of operations whose request may authorize a successor
/// completion, each with its own argument check.
const SUCCESSORS: &[Successor] = &[
    Successor {
        operation: SUCCESSOR_OPERATION,
        check: SuccessorCheck::KeySigned(judge_apply_staged),
        changes_selection: false,
        set_rule: SetRule::Unnamed,
    },
    Successor {
        operation: applied_update::UPDATE_OPERATION,
        check: SuccessorCheck::Receipted(judge_bundle_set_update),
        changes_selection: true,
        set_rule: SetRule::SignedArgument,
    },
    Successor {
        operation: REISSUE_OPERATION,
        check: SuccessorCheck::Receipted(judge_registrations_reissue),
        changes_selection: false,
        set_rule: SetRule::Unnamed,
    },
];

/// The node signed the successor under the request the proof is for.
fn verify_under_proof(
    link: &Link,
    request: &SignedRequest,
    proof: &VerifiedUpdateProof,
    verifier: &Verifier<'_>,
) -> std::result::Result<(), ChainRefusal> {
    apply_authority::verify_node_signature_under_request(
        &link.canonical,
        &link.signature,
        &link.authority,
        request,
        verifier.node_key,
    )
    .map_err(|error| {
        ChainRefusal::new("completion_successor_request_invalid", format!("{error:#}"))
    })?;
    let digest = request.digest().map_err(|error| {
        ChainRefusal::new("completion_successor_request_invalid", error.to_string())
    })?;
    if proof.request_digest() != digest {
        return Err(ChainRefusal::new(
            "completion_successor_request_invalid",
            "the proof is for another request than the one the successor embeds",
        ));
    }
    Ok(())
}

/// A successor a `node.bundle-set.update` request stands behind. The proof
/// already tied the signer's key, the request, the prepared record and the
/// registrations together; what is left is the node's signature on the
/// successor under that request, and that the proof is for this request.
fn judge_bundle_set_update(
    _pred: &Link,
    link: &Link,
    request: &SignedRequest,
    proof: &VerifiedUpdateProof,
    verifier: &Verifier<'_>,
) -> std::result::Result<(), ChainRefusal> {
    verify_under_proof(link, request, proof, verifier)
}

/// The request behind a successor verifies under the key it names, for the
/// one operation that authorizes this kind of successor, and the node signed
/// the successor under it.
fn verify_request_authority(
    link: &Link,
    request: &SignedRequest,
    verifier: &Verifier<'_>,
    operation: &str,
) -> std::result::Result<(), ChainRefusal> {
    apply_authority::verify(
        &link.canonical,
        &link.signature,
        &link.authority,
        Some(request),
        &Acceptance {
            node_key: verifier.node_key,
            operator_key: verifier.operator_key,
            operations: &[operation],
            allow_node_alone: false,
            claimed_operator: request.body.signer_fingerprint.as_str(),
        },
    )
    .map(|_| ())
    .map_err(|error| {
        ChainRefusal::new("completion_successor_request_invalid", format!("{error:#}"))
    })
}

/// The request was judged against the completion this successor replaces.
fn require_judged_against(
    pred: &Link,
    request: &SignedRequest,
) -> std::result::Result<(), ChainRefusal> {
    let judged = request.body.precondition.get(FACT_INIT_COMPLETION);
    if judged.map(String::as_str) != Some(pred.digest.as_str()) {
        return Err(ChainRefusal::new(
            "completion_successor_judged_against",
            "the request was judged against another completion than the one this succeeds",
        ));
    }
    Ok(())
}

/// A successor a `node.registrations.reissue` request stands behind. The
/// signer is whoever the one check admitted and holds a grant the log
/// records; no operator lineage is read. It changes the digest of
/// registrations the completion already names, and nothing else.
fn judge_registrations_reissue(
    pred: &Link,
    link: &Link,
    request: &SignedRequest,
    proof: &VerifiedUpdateProof,
    verifier: &Verifier<'_>,
) -> std::result::Result<(), ChainRefusal> {
    verify_under_proof(link, request, proof, verifier)?;
    require_judged_against(pred, request)?;
    for name in pred.registrations.keys() {
        if !link.registrations.contains_key(name) {
            return Err(ChainRefusal::new(
                "completion_successor_registration_removed",
                format!("the successor drops the registration of `{name}`"),
            ));
        }
    }
    for name in link.registrations.keys() {
        if !pred.registrations.contains_key(name) {
            return Err(ChainRefusal::new(
                "completion_successor_registration_added",
                format!("the successor adds the registration of `{name}`; a re-issue adds none"),
            ));
        }
    }
    if link.registrations == pred.registrations {
        return Err(ChainRefusal::new(
            "completion_successor_no_change",
            "the successor changes no registration",
        ));
    }
    Ok(())
}

/// A successor an operator-signed `node.bundle.apply-staged` request stands
/// behind.
fn judge_apply_staged(
    pred: &Link,
    link: &Link,
    request: &SignedRequest,
    verifier: &Verifier<'_>,
) -> std::result::Result<(), ChainRefusal> {
    verify_request_authority(link, request, verifier, SUCCESSOR_OPERATION)?;
    let arguments = parse_arguments(request)?;
    if arguments.mode != ApplyMode::Live {
        return Err(ChainRefusal::new(
            "completion_successor_mode",
            "the apply request says `next_start`; only a request that says `live` authorizes a successor",
        ));
    }
    require_judged_against(pred, request)?;
    check_registrations(pred, link, &arguments.name)?;
    let names = link.registrations.keys().cloned().collect();
    let after =
        bundle_set_after(&names, &arguments.name, &arguments.staged_digest).map_err(|error| {
            ChainRefusal::new("completion_successor_set_mismatch", error.to_string())
        })?;
    if after != arguments.expected_bundle_set {
        return Err(ChainRefusal::new(
            "completion_successor_set_mismatch",
            "the registration set the successor holds is not the one the request expects",
        ));
    }
    Ok(())
}

/// The successor adds or changes the registration of the bundle the request
/// names and nothing else: no other bundle's digest moves, none is removed, and
/// an empty change is refused.
fn check_registrations(
    pred: &Link,
    link: &Link,
    named: &str,
) -> std::result::Result<(), ChainRefusal> {
    for name in pred.registrations.keys() {
        if !link.registrations.contains_key(name) {
            return Err(ChainRefusal::new(
                "completion_successor_registration_removed",
                format!("the successor drops the registration of `{name}`"),
            ));
        }
    }
    let changed: Vec<&str> = link
        .registrations
        .iter()
        .filter(|(name, digest)| pred.registrations.get(*name) != Some(*digest))
        .map(|(name, _)| name.as_str())
        .collect();
    match changed.as_slice() {
        [] => Err(ChainRefusal::new(
            "completion_successor_no_change",
            "the successor changes no registration",
        )),
        [only] if *only == named => Ok(()),
        other => Err(ChainRefusal::new(
            "completion_successor_unnamed_bundle",
            format!(
                "the request names `{named}`; the successor changes {}",
                other.join(", ")
            ),
        )),
    }
}

fn chain_directory(onboarding: &Path) -> PathBuf {
    onboarding.join(CHAIN_DIRECTORY)
}

fn link_file_name(sequence: u64, digest: &str) -> String {
    format!("{sequence:08}-{digest}.json")
}

fn parse_link_file_name(name: &str) -> Option<(u64, &str)> {
    let stem = name.strip_suffix(".json")?;
    let (sequence, digest) = stem.split_once('-')?;
    if sequence.len() != 8 || !crate::offline_operation::contract::is_digest(digest) {
        return None;
    }
    Some((sequence.parse().ok()?, digest))
}

/// The chain read from disk: the links in order, root first, and the stray
/// files beyond the head that were not part of it.
#[derive(Debug)]
pub(super) struct Chain {
    pub(super) links: Vec<Link>,
    pub(super) unpublished: Vec<String>,
}

impl Chain {
    pub(super) fn head(&self) -> &Link {
        self.links.last().expect("a chain holds its root")
    }
}

/// Read the chain whose head record is `head_bytes`, from `onboarding`
/// (`config/onboarding`). A node that never took a successor has no chain
/// directory, and its head is its root. Refusals are typed and load nothing
/// beyond the last good link.
pub(super) fn read_chain(
    onboarding: &Path,
    head_bytes: &[u8],
    verifier: &Verifier<'_>,
    ledger: &dyn Fn(&str) -> Result<Receipt>,
) -> std::result::Result<Chain, ChainRefusal> {
    let head = Link::parse(head_bytes.to_vec())
        .map_err(|error| ChainRefusal::new("completion_chain_broken", format!("{error:#}")))?;
    // A head with no predecessor is judged alone. A chain directory beside it
    // belongs to an earlier root and is set aside by the next writer.
    if head.is_root() {
        return Ok(Chain {
            links: vec![head],
            unpublished: Vec::new(),
        });
    }
    let directory = chain_directory(onboarding);
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ChainRefusal::new(
                "completion_chain_broken",
                "the head names a predecessor and the chain directory is absent",
            ));
        }
        Err(error) => {
            return Err(ChainRefusal::new(
                "completion_chain_broken",
                format!("read the chain directory: {error}"),
            ));
        }
    };
    let mut files: Vec<(u64, String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            ChainRefusal::new(
                "completion_chain_broken",
                format!("read a chain entry: {error}"),
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((sequence, digest)) = parse_link_file_name(&name) else {
            return Err(ChainRefusal::new(
                "completion_chain_link_name",
                format!("`{name}` is not a chain link name"),
            ));
        };
        let file_type = entry.file_type().map_err(|error| {
            ChainRefusal::new(
                "completion_chain_broken",
                format!("inspect `{name}`: {error}"),
            )
        })?;
        if !file_type.is_file() {
            return Err(ChainRefusal::new(
                "completion_chain_link_name",
                format!("`{name}` is not a regular file"),
            ));
        }
        if sequence >= MAX_LINKS {
            return Err(ChainRefusal::new(
                "completion_chain_broken",
                "the chain is too long",
            ));
        }
        files.push((sequence, digest.to_owned(), entry.path()));
    }
    files.sort();
    let mut links: Vec<Link> = Vec::new();
    for (position, (sequence, digest, path)) in files.iter().enumerate() {
        if *sequence != position as u64 {
            return Err(ChainRefusal::new(
                "completion_chain_broken",
                format!("the chain skips from sequence {position} to {sequence}"),
            ));
        }
        let bytes =
            lillux::read_regular_file_bounded_no_follow(path, super::INIT_COMPLETION_MAX_BYTES)
                .map_err(|error| {
                    ChainRefusal::new("completion_chain_broken", format!("{error:#}"))
                })?;
        let link = Link::parse(bytes)
            .map_err(|error| ChainRefusal::new("completion_chain_broken", format!("{error:#}")))?;
        if &link.digest != digest {
            return Err(ChainRefusal::new(
                "completion_chain_link_name",
                format!("link {sequence}'s file name does not carry its digest"),
            ));
        }
        links.push(link);
    }
    // The head record is the commit point: it must be a link, byte for byte.
    // A link after it was written and never published.
    let Some(head_position) = links.iter().position(|link| link.bytes == head_bytes) else {
        return Err(ChainRefusal::new(
            "completion_chain_head_mismatch",
            "the head record is not a link of the chain",
        ));
    };
    let unpublished = links
        .drain(head_position + 1..)
        .map(|link| link.digest)
        .collect();
    let Some(root) = links.first() else {
        return Err(ChainRefusal::new(
            "completion_chain_broken",
            "the chain has no root",
        ));
    };
    if !root.is_root() {
        return Err(ChainRefusal::new(
            "completion_chain_foreign_root",
            "the chain does not begin at a root completion",
        ));
    }
    refuse_proof_fields(root)?;
    let claimed = root
        .fixed
        .get("operator_fingerprint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    apply_authority::verify(
        &root.canonical,
        &root.signature,
        &root.authority,
        root.request.as_ref(),
        &Acceptance {
            node_key: verifier.node_key,
            operator_key: verifier.operator_key,
            operations: verifier.root_operations,
            allow_node_alone: true,
            claimed_operator: claimed,
        },
    )
    .map_err(|error| {
        ChainRefusal::new("completion_chain_broken", format!("the root: {error:#}"))
    })?;
    apply_authority::require_node_seal(
        &root.authority,
        root.node_seal.as_deref(),
        verifier.node_key,
        &root.canonical,
        "init_completion_unsealed",
        "the chain's root completion",
    )
    .map_err(|error| {
        ChainRefusal::new("completion_chain_broken", format!("the root: {error:#}"))
    })?;
    for pair in links.windows(2) {
        judge_link(&pair[0], &pair[1], verifier)?;
        let request = pair[1]
            .request
            .as_ref()
            .expect("judged links carry a request");
        // An update successor stands on its own proof; boot never reads the
        // ledger for it, so a rotated receipt cannot stop the node.
        if stands_on_proof(&request.body.operation) {
            continue;
        }
        let request_digest = request
            .digest()
            .map_err(|error| ChainRefusal::new("completion_chain_broken", error.to_string()))?;
        match ledger(&request_digest)
            .map_err(|error| ChainRefusal::new("completion_chain_broken", format!("{error:#}")))?
        {
            Receipt::Names(successor) if successor == pair[1].digest => {}
            Receipt::Names(_) => {
                return Err(ChainRefusal::new(
                    "completion_chain_broken",
                    "a link's receipt names another successor than the link",
                ));
            }
            Receipt::Dropped => {}
            Receipt::Absent => {
                return Err(ChainRefusal::new(
                    "completion_chain_broken",
                    "a link's apply request has no receipt in the ledger",
                ));
            }
        }
    }
    Ok(Chain { links, unpublished })
}

/// Write `successor` after `pinned`: the root first if no chain exists yet,
/// then the link, then the head record. Temp-then-rename each, the head last.
/// The caller holds the install lock and has judged the successor with
/// [`check_successor`]; nothing here re-judges it, but a head that is not the
/// predecessor's bytes is refused as a fork.
pub(super) fn write_successor(
    onboarding: &Path,
    head_path: &Path,
    pinned: &Link,
    successor: &Link,
) -> Result<()> {
    stage_successor(onboarding, head_path, pinned, successor)?;
    publish_head(head_path, successor)
}

/// Write the successor's link file beside the chain without publishing it.
/// A link file beyond the pinned head that a crashed run left is set aside
/// first, so the new link follows the head.
pub(super) fn stage_successor(
    onboarding: &Path,
    head_path: &Path,
    pinned: &Link,
    successor: &Link,
) -> Result<()> {
    let current =
        lillux::read_regular_file_bounded_no_follow(head_path, super::INIT_COMPLETION_MAX_BYTES)?;
    if current != pinned.bytes {
        return Err(ChainRefusal::new(
            "completion_successor_forked",
            "the head record is no longer the completion this successor was judged against",
        )
        .into());
    }
    let directory = chain_directory(onboarding);
    if pinned.is_root() {
        end_chain(onboarding)?;
    }
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("create {}", directory.display()))?;
    let mut highest: Option<u64> = None;
    let mut pinned_sequence: Option<u64> = None;
    let mut present = false;
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((sequence, digest)) = parse_link_file_name(&name) {
            highest = Some(highest.map_or(sequence, |held| held.max(sequence)));
            if digest == pinned.digest {
                pinned_sequence = Some(sequence);
            }
            present |= digest == successor.digest;
            files.push((sequence, digest.to_owned(), name, entry.path()));
        }
    }
    // Links after the pinned head belong to a run that never published.
    if let Some(head_sequence) = pinned_sequence {
        let aside = onboarding.join(UNPUBLISHED_DIRECTORY);
        for (sequence, digest, name, path) in &files {
            if *sequence > head_sequence && *digest != successor.digest {
                std::fs::create_dir_all(&aside)?;
                std::fs::rename(path, aside.join(name))?;
            }
        }
        highest = Some(head_sequence);
    }
    if !present {
        let sequence = match highest {
            Some(held) => held + 1,
            None => {
                write_link_file(&directory, 0, pinned)?;
                1
            }
        };
        write_link_file(&directory, sequence, successor)?;
    }
    Ok(())
}

/// Publish a staged successor as the head record: the commit point.
pub(super) fn publish_head(head_path: &Path, successor: &Link) -> Result<()> {
    lillux::atomic_write(head_path, &successor.bytes)
        .map_err(|error| anyhow::anyhow!("write init completion {}: {error}", head_path.display()))
}

/// End the chain: a root completion is being written, so the links of the
/// chain before it are set aside under the digest of that chain's last link.
/// Nothing is deleted; the doctor view lists what was set aside. The ended
/// directory is not signed and says nothing a verifier reads.
pub(super) fn end_chain(onboarding: &Path) -> Result<()> {
    let directory = chain_directory(onboarding);
    let mut last: Option<(u64, String)> = None;
    match std::fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if let Some((sequence, digest)) = parse_link_file_name(&name)
                    && last.as_ref().is_none_or(|(held, _)| sequence > *held)
                {
                    last = Some((sequence, digest.to_owned()));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("read {}", directory.display())),
    }
    let ended = onboarding.join(ENDED_DIRECTORY);
    std::fs::create_dir_all(&ended)?;
    let name = match last {
        Some((_, digest)) => format!("ended-{digest}"),
        None => format!("ended-empty-{}", std::process::id()),
    };
    std::fs::rename(&directory, ended.join(name))
        .with_context(|| format!("set aside {}", directory.display()))
}

fn write_link_file(directory: &Path, sequence: u64, link: &Link) -> Result<()> {
    let path = directory.join(link_file_name(sequence, &link.digest));
    lillux::atomic_write(&path, &link.bytes)
        .map_err(|error| anyhow::anyhow!("write chain link {}: {error}", path.display()))
}

/// Verify a head record that names a predecessor: the whole chain behind it,
/// from the root, against the node's key, the operator keys it knows and the
/// ledger. Unpublished links beyond the head are set aside. The head's other
/// facts (registrations, policy, identity) are checked by the caller as for
/// any completion.
pub(super) fn verify_head_chain(
    app_root: &Path,
    head_path: &Path,
    head_bytes: &[u8],
    node_key: &PublicKey,
    operator_key: &dyn Fn(&str) -> Result<PublicKey>,
    root_operations: &[&str],
) -> Result<()> {
    let onboarding = head_path
        .parent()
        .context("the completion record has no directory")?;
    let position = |at: &GrantPosition, grant: &str| -> std::result::Result<(), PositionRefusal> {
        let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(app_root, node_key)
            .map_err(|_| PositionRefusal::NotCovered)?;
        log.position_holds(at.seq, &at.envelope_hash, grant)
    };
    let verifier = Verifier {
        node_key,
        operator_key,
        root_operations,
        position: &position,
    };
    let ledger = |request_digest: &str| -> Result<Receipt> {
        let node = crate::offline_operation::apply::node_identity(app_root)
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .context("the node has no identity; it is not initialized")?;
        let read = crate::offline_operation::apply::read_receipts(app_root, &node)?;
        let found = read
            .receipts
            .iter()
            .find(|receipt| receipt.body.request_digest == request_digest);
        Ok(match found {
            Some(receipt) => Receipt::Names(
                receipt
                    .body
                    .result
                    .get(RECEIPT_SUCCESSOR_KEY)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ),
            None if read.dropped > 0 => Receipt::Dropped,
            None => Receipt::Absent,
        })
    };
    let chain = read_chain(onboarding, head_bytes, &verifier, &ledger)?;
    set_aside_unpublished(onboarding, &chain)?;
    Ok(())
}

/// The key of a live apply receipt's result that names the successor's digest.
pub(crate) const RECEIPT_SUCCESSOR_KEY: &str = "successor_completion_digest";

/// A link file beyond the head was never published: move it to the sibling
/// `completion-chain-unpublished/` so the chain directory holds only links and
/// a later writer's next sequence follows the head.
fn set_aside_unpublished(onboarding: &Path, chain: &Chain) -> Result<()> {
    if chain.unpublished.is_empty() {
        return Ok(());
    }
    let directory = chain_directory(onboarding);
    let aside = onboarding.join(UNPUBLISHED_DIRECTORY);
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((_, digest)) = parse_link_file_name(&name)
            && chain.unpublished.iter().any(|stray| stray == digest)
        {
            std::fs::create_dir_all(&aside)?;
            std::fs::rename(entry.path(), aside.join(&name))?;
        }
    }
    Ok(())
}

/// Write a successor to the fixture node's pinned completion, as the live
/// delivery will: the registrations on disk become the successor's, and the
/// node key signs it under `request`. The fixture's own chain checks decide
/// whether boot accepts it; nothing here judges the request.
#[cfg(feature = "test-support")]
pub fn write_test_fixture_successor(
    app_root: &Path,
    node_key: &lillux::crypto::Ed25519SigningKey,
    request: &SignedRequest,
) -> Result<()> {
    let head_path = super::init_completion_path(app_root);
    let onboarding = head_path
        .parent()
        .context("the completion record has no directory")?;
    let bytes =
        lillux::read_regular_file_bounded_no_follow(&head_path, super::INIT_COMPLETION_MAX_BYTES)?;
    let pinned = Link::parse(bytes.clone())?;
    let mut document: Value = serde_json::from_slice(&bytes)?;
    let body = document
        .get_mut("body")
        .and_then(Value::as_object_mut)
        .context("the pinned completion has no body")?;
    body.insert(
        "registration_digests".to_owned(),
        serde_json::to_value(super::registration_digests(app_root)?)?,
    );
    body.insert(
        "authority".to_owned(),
        serde_json::to_value(Authority::NodeUnderRequest {
            request_digest: request.digest()?,
            proof_digest: None,
        })?,
    );
    body.insert(
        "previous_completion_digest".to_owned(),
        Value::String(tagged(&pinned.digest)),
    );
    let canonical = lillux::canonical_json(&document["body"])?;
    let signature =
        crate::offline_operation::contract::encode_signature(&node_key.sign(canonical.as_bytes()));
    document["request"] = serde_json::to_value(request)?;
    document["signature"] = Value::String(signature);
    let successor = Link::parse(serde_json::to_vec_pretty(&document)?)?;
    write_successor(onboarding, &head_path, &pinned, &successor)
}

/// Record the applied receipt a live apply writes for `request`, naming the
/// head successor the fixture just wrote, as the live delivery does.
#[cfg(feature = "test-support")]
pub fn write_test_fixture_apply_receipt(app_root: &Path, request: &SignedRequest) -> Result<()> {
    let head_path = super::init_completion_path(app_root);
    let bytes =
        lillux::read_regular_file_bounded_no_follow(&head_path, super::INIT_COMPLETION_MAX_BYTES)?;
    let head = Link::parse(bytes)?;
    let node = crate::offline_operation::apply::node_identity(app_root)
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .context("the node has no identity; it is not initialized")?;
    crate::offline_operation::apply::append_fixture_receipt(
        app_root,
        &node,
        request.clone(),
        serde_json::json!({ RECEIPT_SUCCESSOR_KEY: head.digest }),
    )
}

/// Record enough later applied receipts that the ledger rotates and drops the
/// oldest, as a node that has applied many requests since does.
#[cfg(feature = "test-support")]
pub fn write_test_fixture_aged_out_receipts(app_root: &Path) -> Result<()> {
    use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};
    let node = crate::offline_operation::apply::node_identity(app_root)
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .context("the node has no identity; it is not initialized")?;
    let key = lillux::crypto::generate_signing_key();
    let requests = (0..=crate::offline_operation::apply::LEDGER_ROTATE_AT).map(|tag| {
        let request = SignedRequest::sign(
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: node.fingerprint().to_owned(),
                signer_fingerprint: ryeos_engine::trust::compute_fingerprint(&key.public_key()),
                signer_grant_digest: None,
                signer_origin_site_id: None,
                operation: "node.allow-restart".to_owned(),
                arguments: serde_json::json!({ "tag": tag }),
                inputs: Default::default(),
                expected_result: Default::default(),
                precondition: Default::default(),
                issued_at: "2026-12-24T00:00:00Z".to_owned(),
                not_after: "2026-12-24T01:00:00Z".to_owned(),
            },
            &key,
        )
        .expect("sign a filler request");
        (request, serde_json::json!({ "tag": tag }))
    });
    crate::offline_operation::apply::append_fixture_receipts(app_root, &node, requests)
}

/// Write a successor of a `node.bundle-set.update` as the head, for a fixture
/// node: the node signs it under `request` with the proof built from the
/// given key, grant position and expected set, adding the registrations
/// `added` (name and registration digest). Call it before the registration
/// files are written, as the real update does; the fixture's own chain checks
/// decide whether boot accepts it.
#[cfg(feature = "test-support")]
pub fn write_test_fixture_update_successor(
    app_root: &Path,
    node_key: &lillux::crypto::Ed25519SigningKey,
    request: &SignedRequest,
    signer_public_key: String,
    grant_position: super::update_proof::GrantPosition,
    expected_bundle_set: String,
    added: &[(&str, &str)],
) -> Result<()> {
    use ryeos_app::bundle_set_transaction::{BundleSetActionKind, PreparedBundleSetAction};
    let head_path = super::init_completion_path(app_root);
    let onboarding = head_path
        .parent()
        .context("the completion record has no directory")?;
    let bytes =
        lillux::read_regular_file_bounded_no_follow(&head_path, super::INIT_COMPLETION_MAX_BYTES)?;
    let pinned = Link::parse(bytes)?;
    let actions: Vec<PreparedBundleSetAction> = added
        .iter()
        .map(|(name, digest)| PreparedBundleSetAction {
            bundle_name: (*name).to_owned(),
            kind: BundleSetActionKind::Add,
            old_tree_digest: None,
            new_tree_digest: Some("0".repeat(64)),
            old_registration_digest: None,
            new_registration_digest: Some((*digest).to_owned()),
            new_tree_source: None,
            new_registration_source: None,
        })
        .collect();
    let prospective = super::update_completion::prepare_bundle_set_update_completion(
        app_root,
        super::update_completion::UpdateSuccessorInput {
            node: node_key,
            request,
            signer_public_key,
            grant_position,
            expected_bundle_set,
            actions: &actions,
            // A fixture node has no selection file to match.
            active_selection_digest: "f".repeat(64),
        },
    )?;
    let successor = Link::parse(prospective.bytes)?;
    write_successor(onboarding, &head_path, &pinned, &successor)
}

/// Publish the new completion a bundle-set update was prepared with, as the
/// node's head. A successor goes through the chain: its link file is written
/// first, then the head, and a head that already is these bytes, or a link a
/// crash left, makes the retry finish what is missing. A root completion ends
/// the chain before it and is written as the head. The bytes come from the
/// apply's own prepared and sealed record; the chain is judged at every start.
pub(crate) fn publish_completion(app_root: &Path, bytes: &[u8]) -> Result<()> {
    publish_at(&super::init_completion_path(app_root), bytes)
}

fn publish_at(head_path: &Path, bytes: &[u8]) -> Result<()> {
    let onboarding = head_path
        .parent()
        .context("the completion record has no directory")?;
    let candidate = Link::parse(bytes.to_vec())?;
    lillux::with_exclusive_file_lock(head_path, || {
        let current = lillux::read_optional_regular_file_bounded_no_follow(
            head_path,
            super::INIT_COMPLETION_MAX_BYTES,
        )?;
        if current.as_deref() == Some(bytes) {
            return Ok(());
        }
        if candidate.is_root() {
            end_chain(onboarding)?;
            return lillux::atomic_write(head_path, bytes).map_err(|error| {
                anyhow::anyhow!("write init completion {}: {error}", head_path.display())
            });
        }
        let current = current.context("a successor completion needs a head to succeed")?;
        write_successor(onboarding, head_path, &Link::parse(current)?, &candidate)
    })
}

/// The one publisher of a bundle-set update's completion on a node.
pub struct ChainCompletionPublisher;

impl ryeos_app::bundle_set_transaction::CompletionPublisher for ChainCompletionPublisher {
    fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> Result<()> {
        publish_completion(app_root, bytes)
    }
}

#[cfg(test)]
mod tests;
