//! Cross-node qualification testimony: origin export, receiver acceptance and
//! launch-time re-verification.
//!
//! A testimony is the origin operator's signed statement over the origin
//! node's own signed qualification. The receiver never runs the origin's
//! verifier. It re-derives every digest, coordinate and claim it can, admits
//! the testimony only under signed acceptance policy data that names the
//! attester, and publishes its own node-signed acceptance in a namespace that
//! no local-qualification reader consults. A remote testimony is therefore
//! never returned as, or counted as, a local qualification witness.
//!
//! The content lane is portable between nodes. The receiver activates the same
//! signed release itself, and every use prepares that activation freshly and
//! requires its subject to equal the origin's in portable form: the origin's
//! receipt, binding and node fingerprint are the origin's own records, and the
//! receiver's freshly authenticated equivalents take their place. Each way the
//! receiver's content, policy, producer recipes or verifier can differ from
//! what the origin qualified is a [`RemoteContentTestimonyRefusal`] naming the
//! field and its fix.

use anyhow::{Context as _, bail, ensure};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;
use ryeos_node_runtime::node_policy::sections::runtime_products::{
    RuntimeProductEntry, RuntimeProductsPolicy,
};
use ryeos_node_runtime::operator_identity::OperatorPublicIdentity;
use ryeos_state::external_content::products::composition::{
    AdmittedProductQualification, ProductRelationship, ProductRelationshipQualification,
    ProductSelection,
};
use ryeos_state::external_content::products::publication::{
    ProductCaptureCoordinate, VerifiedProductWitness,
};
use ryeos_state::external_content::products::qualification::{
    ProductQualificationEvidence, ProductQualificationPolicySource, QualificationRefused,
};
use ryeos_state::external_content::products::qualification_testimony::{
    MAX_REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_BYTES,
    MAX_REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_BYTES,
    MAX_REMOTE_QUALIFICATION_TESTIMONY_AGE_SECONDS, QualificationLane,
    REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM, REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_SCHEMA,
    REMOTE_QUALIFICATION_ACCEPTANCE_POLICY,
    REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_HEAD_NAMESPACE,
    REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_SCHEMA,
    REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE, RemoteQualificationAcceptanceEvidence,
    RemoteQualificationAcceptanceIssuer, RemoteQualificationAcceptancePolicy,
    RemoteQualificationAcceptanceSuperseded, RemoteQualificationAcceptanceTombstone,
    RemoteQualificationEvidence, RemoteQualificationTestimonyBody,
    VerifiedRemoteQualificationTestimony, admit, verify_remote_qualification_testimony,
};
use ryeos_state::external_content::products::transfer::{
    MAX_PRODUCT_ADMISSION_ATTESTATION_BYTES, ProductWitnessSource, RECEIVED_PRODUCT_POLICY,
    ReceivedProductEvidence,
};
use ryeos_state::external_content::qualification_evidence::ContentQualificationEvidence;
use ryeos_state::external_content::qualification_purpose::QualificationSubject;
use ryeos_state::object_closure::{ObjectClosureLimits, load_exact_cas_object_with_cas};
use ryeos_state::objects::{
    Attestation, RetainedExternalRuntimeContentQualification, RetainedRemoteQualificationTestimony,
    canonical_value_digest,
};
use ryeos_state::{CasMutationGuard, PinnedStateAuthority};

use super::content_qualification::{
    PreparedContentQualificationSource, load_current_qualified_content, prepare_receiver_source,
};
use super::product_qualification::{
    QualificationOrigin, load_current_qualification,
    require_current_consumer_content_for_selection, require_unguarded_resolution,
    resolve_consumer_definition_in_generation, resolve_current_bundle_qualification_policy,
    verify_current_external_runtime_qualification, verify_current_product_qualification_for_export,
    with_state_guard,
};
use super::product_receipt::{ProductSourceVerification, load_product_source};
use crate::handler_context::HandlerContext;
use crate::node_config::sections::external_execution::{
    ExternalRuntimeContentQualificationBinding, ExternalRuntimeQualificationBinding,
};
use crate::state::AppState;

const ACCEPTANCE_POLICY_FIELD: &str = "remote_qualification_acceptance_policy";

/// The selected qualification, acceptance or product disagrees with the
/// remote testimony the receiver holds. The request is well formed; only a
/// different selection (or a fresh acceptance) cures it, so it is a conflict
/// the caller is told about, never an internal failure and never retryable
/// as is. It travels as an `anyhow` cause and keeps its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedQualificationRefused {
    message: String,
}

impl SelectedQualificationRefused {
    pub const CODE: &'static str = "selected_qualification_refused";

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for SelectedQualificationRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SelectedQualificationRefused {}

fn selection_refused(message: &str) -> anyhow::Error {
    anyhow::Error::new(SelectedQualificationRefused::new(message))
}

/// The profile has no acceptance for a runtime product slot, or has more than
/// one.
pub const RUNTIME_PRODUCT_ACCEPTANCE_MISSING: &str = "runtime_product_acceptance_missing";
pub const RUNTIME_PRODUCT_ACCEPTANCE_AMBIGUOUS: &str = "runtime_product_acceptance_ambiguous";
/// The keys a profile entry pins are not the keys its acceptance recorded.
pub const RUNTIME_PRODUCT_KEYS_CHANGED: &str = "runtime_product_keys_changed";
/// A selector named an acceptance the applied node policy generation issued.
/// Only an operator's acceptance can be named by a binding or a selection.
pub const PROFILE_ACCEPTANCE_NOT_SELECTABLE: &str = "profile_acceptance_not_selectable";

/// A typed refusal about a profile-issued acceptance. Its `code` is one of the
/// constants above; it travels as an `anyhow` cause and keeps its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileAcceptanceRefused {
    code: &'static str,
    message: String,
}

impl ProfileAcceptanceRefused {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for ProfileAcceptanceRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProfileAcceptanceRefused {}

pub(crate) fn profile_acceptance_refused(
    code: &'static str,
    message: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(ProfileAcceptanceRefused::new(code, message))
}

/// A binding or selection may name only an operator's acceptance. One the
/// node policy generation issued is the profile's own record of what it
/// admitted; it is looked up by the profile entry, never selected.
fn require_selectable_acceptance(
    evidence: &RemoteQualificationAcceptanceEvidence,
) -> anyhow::Result<()> {
    if matches!(
        evidence.issuer,
        RemoteQualificationAcceptanceIssuer::ProfileGeneration { .. }
    ) {
        return Err(profile_acceptance_refused(
            PROFILE_ACCEPTANCE_NOT_SELECTABLE,
            "the acceptance was issued by the applied node policy generation; a binding or selection can name only an operator's acceptance",
        ));
    }
    Ok(())
}

/// A testimony the origin has derived and the operator has yet to sign. The
/// daemon holds no operator key: the operator signs
/// [`Attestation::signing_bytes`] of `unsigned` where the key lives and
/// submits the result, which [`finish_testimony_export`] verifies.
#[derive(Debug, Clone)]
pub struct TestimonyPreparation {
    pub unsigned: Attestation,
    pub coordinate_id: String,
}

/// The origin's exported, operator-signed testimony.
#[derive(Debug, Clone)]
pub struct TestimonyExport {
    pub testimony: Attestation,
    pub testimony_hash: String,
    pub coordinate_id: String,
}

/// The receiver's recorded acceptance of one testimony.
#[derive(Debug, Clone)]
pub struct TestimonyAcceptance {
    pub testimony_hash: String,
    pub acceptance_hash: String,
    pub coordinate_id: String,
    pub reused_existing: bool,
}

/// A remote testimony that passed every live check at launch. It is a
/// distinct type from a local qualification witness on purpose: nothing that
/// accepts a witness accepts this.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedRemoteRuntimeTestimony {
    pub(crate) acceptance_hash: String,
    pub(crate) acceptance: RemoteQualificationAcceptanceEvidence,
    /// The origin's qualification attestation hash, unmodified.
    pub(crate) qualification_attestation_hash: String,
    /// The origin's evidence, unmodified.
    pub(crate) evidence: ProductQualificationEvidence,
}

/// A remote content testimony that passed every live check at launch. It is
/// a distinct type from a published content qualification on purpose: the
/// evidence and attestation hash are the origin's, and nothing that accepts a
/// local qualification accepts this.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedRemoteRuntimeContentTestimony {
    pub(crate) acceptance_hash: String,
    pub(crate) acceptance: RemoteQualificationAcceptanceEvidence,
    /// The origin's coordinate for the content qualification.
    pub(crate) coordinate_id: String,
    /// The origin's qualification attestation hash, unmodified.
    pub(crate) qualification_attestation_hash: String,
    /// The origin's evidence, unmodified.
    pub(crate) evidence: ContentQualificationEvidence,
    /// This node's own fresh preparation of the same content. Its subject
    /// equals the origin's in portable form; its local join names this node's
    /// receipt and binding.
    pub(crate) receiver_source: PreparedContentQualificationSource,
}

/// Why this node refuses to use a remote content testimony for its own
/// activation. Each refusal names what was seen on both sides and the
/// operator's fix; `code` is stable for clients to branch on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteContentTestimonyRefusal {
    /// This node holds no completed activation of the program it resolves
    /// for the testimony's activation.
    NoLocalActivation { activation_ref: String },
    /// This node's activated content differs from the origin's in portable
    /// form. `fields` names every differing portable field.
    IdentityDiffers {
        fields: Vec<&'static str>,
        origin_activation_program_digest: String,
        receiver_activation_program_digest: String,
        origin_manifest_hash: String,
        receiver_manifest_hash: String,
    },
    /// The qualification policy (or the required claims of the signed
    /// allowance) this node resolves is not what the origin qualified under.
    PolicyDiffers {
        policy_ref: String,
        origin_effective_definition_digest: String,
        receiver_effective_definition_digest: String,
        origin_required_claims: Vec<String>,
        receiver_required_claims: Vec<String>,
    },
    /// A producer recipe differs by signed content, or exists on one side
    /// only. Digests are of the recipe's content identity.
    ProducerDiffers {
        scenario: String,
        origin_recipe: Option<String>,
        receiver_recipe: Option<String>,
    },
    /// The verifier this node resolves is not the one the origin ran.
    VerifierDiffers {
        origin_admitted: String,
        receiver_admitted: String,
        origin_realized: String,
        receiver_realized: String,
    },
    /// The acceptance was recorded under a superseded acceptance schema.
    AcceptanceSuperseded { recorded_schema: String },
}

impl RemoteContentTestimonyRefusal {
    pub(crate) fn policy_differs(
        origin: &ProductQualificationPolicySource,
        origin_required_claims: &[String],
        receiver: &ProductQualificationPolicySource,
        receiver_required_claims: &[String],
    ) -> Self {
        Self::PolicyDiffers {
            policy_ref: origin.canonical_ref.clone(),
            origin_effective_definition_digest: origin.effective_definition_digest.clone(),
            receiver_effective_definition_digest: receiver.effective_definition_digest.clone(),
            origin_required_claims: origin_required_claims.to_vec(),
            receiver_required_claims: receiver_required_claims.to_vec(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::NoLocalActivation { .. } => "remote_content_no_local_activation",
            Self::IdentityDiffers { .. } => "remote_content_identity_differs",
            Self::PolicyDiffers { .. } => "remote_content_policy_differs",
            Self::ProducerDiffers { .. } => "remote_content_producer_differs",
            Self::VerifierDiffers { .. } => "remote_content_verifier_differs",
            Self::AcceptanceSuperseded { .. } => "remote_content_acceptance_superseded",
        }
    }

    pub fn fix(&self) -> String {
        match self {
            Self::NoLocalActivation { activation_ref } => format!(
                "activate the same signed release on this node first (`ryeos external-content activate {activation_ref} <online|offline> [offline-archive-root]`), then retry"
            ),
            Self::IdentityDiffers {
                origin_activation_program_digest,
                receiver_activation_program_digest,
                ..
            } => format!(
                "install and activate the signed Bundle release the origin qualified (activation program {origin_activation_program_digest}), or re-qualify at the origin against the release this node runs (activation program {receiver_activation_program_digest}) and export that testimony"
            ),
            Self::PolicyDiffers {
                policy_ref,
                origin_effective_definition_digest,
                ..
            } => format!(
                "install the signed qualification policy and consumer allowance the origin qualified under ({policy_ref}, effective definition {origin_effective_definition_digest}), or re-qualify at the origin under what this node resolves"
            ),
            Self::ProducerDiffers { scenario, .. } => format!(
                "install the producer recipe the origin qualified for scenario {scenario}, or re-qualify at the origin under the recipe this node resolves"
            ),
            Self::VerifierDiffers {
                origin_admitted,
                origin_realized,
                ..
            } => format!(
                "install the verifier the acceptance policy pins (admitted definition {origin_admitted}, realized definition {origin_realized}) with its pinned content resident and bound on this node, or re-qualify at the origin with the verifier this node resolves"
            ),
            Self::AcceptanceSuperseded { recorded_schema } => {
                RemoteQualificationAcceptanceSuperseded {
                    recorded_schema: recorded_schema.clone(),
                }
                .fix()
                .to_owned()
            }
        }
    }

    fn seen(&self) -> String {
        match self {
            Self::NoLocalActivation { activation_ref } => format!(
                "this node holds no completed activation of {activation_ref} for the program it resolves"
            ),
            Self::IdentityDiffers {
                fields,
                origin_activation_program_digest,
                receiver_activation_program_digest,
                origin_manifest_hash,
                receiver_manifest_hash,
            } => format!(
                "this node's activated content differs from the qualified content in {}: activation program origin {origin_activation_program_digest} here {receiver_activation_program_digest}, manifest origin {origin_manifest_hash} here {receiver_manifest_hash}",
                fields.join(", ")
            ),
            Self::PolicyDiffers {
                policy_ref,
                origin_effective_definition_digest,
                receiver_effective_definition_digest,
                origin_required_claims,
                receiver_required_claims,
            } => format!(
                "qualification policy {policy_ref} differs: effective definition origin {origin_effective_definition_digest} here {receiver_effective_definition_digest}, required claims origin [{}] here [{}]",
                origin_required_claims.join(", "),
                receiver_required_claims.join(", ")
            ),
            Self::ProducerDiffers {
                scenario,
                origin_recipe,
                receiver_recipe,
            } => format!(
                "producer recipe for scenario {scenario} differs: origin {} here {}",
                origin_recipe.as_deref().unwrap_or("absent"),
                receiver_recipe.as_deref().unwrap_or("absent")
            ),
            Self::VerifierDiffers {
                origin_admitted,
                receiver_admitted,
                origin_realized,
                receiver_realized,
            } => format!(
                "verifier differs: admitted definition origin {origin_admitted} here {receiver_admitted}, realized definition origin {origin_realized} here {receiver_realized}"
            ),
            Self::AcceptanceSuperseded { recorded_schema } => format!(
                "the acceptance was recorded under {recorded_schema}, not {REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_SCHEMA}"
            ),
        }
    }
}

impl std::fmt::Display for RemoteContentTestimonyRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: {}. Fix: {}",
            self.code(),
            self.seen(),
            self.fix()
        )
    }
}

impl std::error::Error for RemoteContentTestimonyRefusal {}

/// A superseded acceptance met on the content lane is reported in that
/// lane's own vocabulary; every other error passes through unchanged.
fn content_acceptance_refusal(error: anyhow::Error) -> anyhow::Error {
    let superseded = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<RemoteQualificationAcceptanceSuperseded>()
            .map(|refusal| refusal.recorded_schema.clone())
    });
    match superseded {
        Some(recorded_schema) => {
            RemoteContentTestimonyRefusal::AcceptanceSuperseded { recorded_schema }.into()
        }
        None => error,
    }
}

/// Origin side, blocking. The origin prepares only what it would itself launch
/// on now: the exact local qualification must pass the origin's full current
/// verification, so a stale proof is refused rather than prepared.
pub fn prepare_testimony_blocking(
    state: &AppState,
    context: &HandlerContext,
    operator: &OperatorPublicIdentity,
    qualification_hash: &str,
    acceptance_policy_ref: &str,
    now: &str,
    project_context_resolver: &dyn super::product_qualification::QualificationProjectContextResolver,
) -> anyhow::Result<TestimonyPreparation> {
    require_unguarded_resolution("remote qualification testimony export")?;
    ensure!(
        lillux::valid_hash(qualification_hash),
        "qualification hash must be a canonical hash"
    );
    let owner_principal = operator.principal_id();
    let limits = closure_limits(state)?;
    let authority = state.state_store.pinned_state_authority()?;
    let witness = with_state_guard(&authority, |guard| {
        load_current_qualification(
            state,
            &authority,
            guard,
            limits,
            &owner_principal,
            qualification_hash,
        )
    })?;
    // A policy with a consumer context cannot be checked as a runtime
    // snapshot; its qualification is re-verified the way product selection
    // admits it. Both routes refuse unless the origin would itself select the
    // exact proof now.
    let current = if witness
        .evidence
        .policy_source
        .policy
        .consumer_execution_context
        .is_some()
    {
        ensure!(
            context.fingerprint == owner_principal,
            "product qualification testimony export requires the configured operator"
        );
        verify_current_product_qualification_for_export(
            state,
            context,
            &witness,
            project_context_resolver,
        )?
    } else {
        let binding = ExternalRuntimeQualificationBinding {
            attestation_hash: qualification_hash.to_owned(),
            owner_principal: owner_principal.clone(),
            qualification: ProductRelationshipQualification {
                policy_ref: Some(witness.evidence.policy_source.canonical_ref.clone()),
                required_claims: witness.evidence.result.claims.clone(),
            },
            remote_testimony: None,
        };
        verify_current_external_runtime_qualification(
            state,
            &binding,
            &witness.evidence.result.subject_manifest_hash,
            Some(project_context_resolver),
        )?
    };
    ensure!(
        current.attestation_hash == witness.attestation_hash
            && current.evidence == witness.evidence,
        "qualification changed while the origin re-verified it"
    );
    let expires_at = testimony_expiry(&witness.attestation, now)?;
    let body = RemoteQualificationTestimonyBody::new_product(
        witness.attestation.clone(),
        state.threads.site_id().to_owned(),
        acceptance_policy_ref.to_owned(),
    )?;
    Ok(TestimonyPreparation {
        unsigned: body.prepare(operator.fingerprint(), now.to_owned(), expires_at)?,
        coordinate_id: witness.coordinate_id,
    })
}

/// Names the activated content a content testimony speaks to, the way a
/// launch names it: the activation, the origin's coordinate and the manifest
/// of the runtime content.
#[derive(Debug, Clone)]
pub struct ContentExportSelection {
    pub activation_ref: String,
    pub coordinate_id: String,
    pub manifest_hash: String,
}

/// Origin side for the content lane, blocking. The exact published content
/// qualification must pass the origin's full current verification, as a launch
/// requires, so a stale proof is refused rather than prepared. A content
/// qualification carries no expiry of its own, so the testimony lives for the
/// maximum testimony age, or less when the qualification expires sooner.
pub fn prepare_content_testimony_blocking(
    state: &AppState,
    context: &HandlerContext,
    operator: &OperatorPublicIdentity,
    selection: &ContentExportSelection,
    qualification_hash: &str,
    acceptance_policy_ref: &str,
    now: &str,
) -> anyhow::Result<TestimonyPreparation> {
    require_unguarded_resolution("remote content qualification testimony export")?;
    for (label, hash) in [
        ("qualification hash", qualification_hash),
        ("coordinate id", selection.coordinate_id.as_str()),
        ("manifest hash", selection.manifest_hash.as_str()),
    ] {
        ensure!(
            lillux::valid_hash(hash),
            "content {label} must be a canonical hash"
        );
    }
    let owner_principal = operator.principal_id();
    ensure!(
        context.fingerprint == owner_principal,
        "content testimony export requires the configured operator"
    );
    let published = load_current_qualified_content(
        state,
        context,
        &selection.activation_ref,
        &selection.coordinate_id,
        qualification_hash,
        &selection.manifest_hash,
    )?;
    ensure!(
        published.coordinate_id == selection.coordinate_id
            && published.attestation_hash == qualification_hash
            && published.evidence.purpose.owner_fingerprint == owner_principal,
        "published content qualification differs from the requested coordinate or operator"
    );
    let expires_at = testimony_expiry(&published.attestation, now)?;
    let body = RemoteQualificationTestimonyBody::new_content(
        published.attestation.clone(),
        state.threads.site_id().to_owned(),
        selection.activation_ref.clone(),
        acceptance_policy_ref.to_owned(),
    )?;
    Ok(TestimonyPreparation {
        unsigned: body.prepare(operator.fingerprint(), now.to_owned(), expires_at)?,
        coordinate_id: published.coordinate_id,
    })
}

/// A signed testimony the origin refuses to take for what it prepared, with
/// the cure each refusal names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TestimonySubmissionRefusal {
    #[error(
        "qualification_testimony_unsigned: the submitted testimony carries no signature; the \
         operator signs the prepared testimony with its own key, which `ryeos external-content \
         export-qualification-testimony` does"
    )]
    Unsigned,
    #[error(
        "qualification_testimony_stale: the testimony was issued at {issued_at}, outside the \
         {window_secs} second window this node accepts a signature in; export again"
    )]
    Stale { issued_at: String, window_secs: i64 },
    #[error(
        "qualification_testimony_differs: the submitted testimony is not what this node derives \
         from the qualification now; export again so the operator signs the current statement"
    )]
    Differs,
    #[error(
        "qualification_testimony_signature_invalid: the testimony is not signed by the configured \
         operator {operator}: {reason}; sign it with the operator key this node was initialized \
         with"
    )]
    BadSignature { operator: String, reason: String },
}

/// How long after issue a signed testimony may be submitted.
pub const TESTIMONY_SUBMISSION_WINDOW_SECS: i64 = 600;

/// The time a submitted testimony was issued at, which the origin re-derives
/// its own statement with, refused when outside the submission window.
pub fn testimony_issue_time(signed: &Attestation, now_unix: i64) -> anyhow::Result<String> {
    let stale = || TestimonySubmissionRefusal::Stale {
        issued_at: signed.issued_at.clone(),
        window_secs: TESTIMONY_SUBMISSION_WINDOW_SECS,
    };
    let issued = ryeos_effect_contract::rfc3339::parse_unix_seconds(&signed.issued_at)
        .map_err(|_| stale())?;
    if issued > now_unix + 60 || now_unix - issued > TESTIMONY_SUBMISSION_WINDOW_SECS {
        return Err(stale().into());
    }
    Ok(signed.issued_at.clone())
}

/// Accept the operator's signature over a prepared testimony. The submitted
/// attestation must be exactly the prepared statement plus a signature that
/// verifies under the operator's key, as the genesis and signer registry pin
/// it, and the origin node's own qualification.
pub fn finish_testimony_export(
    state: &AppState,
    operator: &OperatorPublicIdentity,
    prepared: TestimonyPreparation,
    signed: &Attestation,
) -> anyhow::Result<TestimonyExport> {
    use base64::Engine as _;
    if signed.signature.is_empty() {
        return Err(TestimonySubmissionRefusal::Unsigned.into());
    }
    let mut stripped = signed.clone();
    stripped.signature.clear();
    if stripped != prepared.unsigned {
        return Err(TestimonySubmissionRefusal::Differs.into());
    }
    let bad_signature = |reason: String| TestimonySubmissionRefusal::BadSignature {
        operator: operator.principal_id(),
        reason,
    };
    let signature = base64::engine::general_purpose::STANDARD
        .decode(&signed.signature)
        .map_err(|error| bad_signature(format!("the signature is not base64: {error}")))?;
    let testimony = RemoteQualificationTestimonyBody::finish(
        prepared.unsigned,
        &signature,
        operator.verifying_key(),
        state.identity.verifying_key(),
    )
    .map_err(|error| bad_signature(format!("{error:#}")))?;
    Ok(TestimonyExport {
        testimony_hash: canonical_value_digest(&testimony.to_value())?,
        testimony,
        coordinate_id: prepared.coordinate_id,
    })
}

/// Testimony expires at the qualification's own expiry or the maximum
/// testimony age after export, whichever is sooner. A local qualification
/// carries no expiry of its own; the testimony bound is what limits it.
fn testimony_expiry(qualification: &Attestation, now: &str) -> anyhow::Result<String> {
    let parse = |label: &str, value: &str| {
        ryeos_effect_contract::rfc3339::parse_unix_nanos(value)
            .with_context(|| format!("{label} is not an RFC 3339 time"))
    };
    let max_age_nanos = i128::from(MAX_REMOTE_QUALIFICATION_TESTIMONY_AGE_SECONDS) * 1_000_000_000;
    let limit = parse("export time", now)? + max_age_nanos;
    let expiry = match qualification.expires_at.as_deref() {
        Some(own) => limit.min(parse("qualification expiry", own)?),
        None => limit,
    };
    let expiry_seconds = i64::try_from(expiry.div_euclid(1_000_000_000))
        .context("testimony expiry is out of range")?;
    ryeos_effect_contract::rfc3339::format_unix_seconds(expiry_seconds)
}

/// Controller side, blocking. `owner_principal` is the authenticated
/// `remote_principal` and `origin_node_key` the pinned key of the configured
/// origin. The testimony is admitted only under the receiver's own signed
/// policy; the resulting node-signed acceptance is idempotent per coordinate
/// and a contradicting head is refused. The product lane joins the testimony
/// to the received product. The content lane has no product: it records the
/// offline re-derivations it performed and leaves source preparation to every
/// use of the acceptance.
pub fn accept_testimony_for_owner(
    state: &AppState,
    owner_principal: &str,
    origin_node_key: &lillux::crypto::VerifyingKey,
    testimony: Attestation,
    now: &str,
) -> anyhow::Result<TestimonyAcceptance> {
    require_unguarded_resolution("remote qualification testimony acceptance")?;
    ensure!(
        testimony.issuer == owner_principal,
        "remote qualification testimony was not issued by the authenticated operator"
    );
    let grant = current_attester_grant(state, owner_principal)?;
    let verified = verify_remote_qualification_testimony(&testimony, &grant.key, origin_node_key)?;
    ensure!(
        verified.evidence.owner_principal() == owner_principal,
        "remote qualification belongs to another owner"
    );
    let policies = resolve_admitting_policies(state, &verified, None)?;
    admit_and_publish_acceptance(
        state,
        AcceptanceAdmission {
            verified,
            policies,
            owner_principal,
            attester_key: &grant.key,
            origin_node_key,
            origin_site_id: &grant.origin_site_id,
            release_tombstone_key: None,
            issuer: RemoteQualificationAcceptanceIssuer::Operator {
                principal: owner_principal.to_owned(),
            },
        },
        now,
    )
}

/// What [`accept_testimony_under_profile`] did with one testimony.
#[derive(Debug, Clone)]
pub enum ProfileTestimonyAcceptance {
    /// The applied node policy generation named this testimony exactly and it
    /// was accepted on that generation's word.
    Accepted(TestimonyAcceptance),
    /// No `runtime_products` entry of the applied generation names this
    /// testimony exactly. Nothing was verified or written; the caller
    /// decides whether another authority may accept it.
    NoProfileEntry,
}

/// Controller side, blocking. Accept a testimony on the word of the applied
/// node policy generation: one of its `runtime_products` entries must name
/// the testimony's attester, origin site and product exactly. The entry is
/// the pin. Its two keys are the only keys the testimony is verified with,
/// and no remote grant or remote pin is read. A key the node's trust registry
/// has revoked, or a release tombstone for the coordinate, attester and
/// origin site, refuses it. The acceptance and qualification policies must
/// still resolve to the digests the entry names, and then admission, the
/// received-product join and publication are exactly the operator path's.
///
/// `deliverer` is the authenticated caller that carried the testimony here.
/// It grants nothing and is only logged.
pub fn accept_testimony_under_profile(
    state: &AppState,
    testimony: Attestation,
    deliverer: &str,
    now: &str,
) -> anyhow::Result<ProfileTestimonyAcceptance> {
    let runtime_products = state.node_policy.require::<RuntimeProductsPolicy>()?;
    let Some(entry) = profile_entry_for_testimony(runtime_products, &testimony)? else {
        return Ok(ProfileTestimonyAcceptance::NoProfileEntry);
    };
    let generation_digest = state.node_policy.generation_digest().to_owned();
    require_unguarded_resolution("remote qualification testimony acceptance")?;
    let attester_key = entry.attester_key()?;
    let origin_node_key = entry.origin_node_key()?;
    let verified =
        verify_remote_qualification_testimony(&testimony, &attester_key, &origin_node_key)?;
    require_profile_entry_match(entry, &verified)?;
    require_unrevoked_profile_keys(&state.engine.trust_store, entry)?;
    let tombstone_key = RemoteQualificationAcceptanceTombstone::key(
        &verified.coordinate_id,
        &entry.attester.principal,
        &entry.attester.origin_site_id,
    )?;
    require_no_release_tombstone(state, &tombstone_key)?;
    ensure!(
        verified.evidence.owner_principal() == entry.attester.principal,
        "remote qualification belongs to another owner"
    );
    let policies = resolve_admitting_policies(
        state,
        &verified,
        Some(PinnedPolicyDigests {
            acceptance: &entry.acceptance_policy_digest,
            qualification: &entry.qualification_policy_digest,
        }),
    )?;
    require_policy_attesters_equal_entry(&policies.acceptance, entry)?;
    tracing::info!(
        deliverer,
        attester = %entry.attester.principal,
        origin_site = %entry.attester.origin_site_id,
        coordinate = %verified.coordinate_id,
        generation = %generation_digest,
        "accepting remote qualification testimony on the applied node policy generation"
    );
    let accepted = admit_and_publish_acceptance(
        state,
        AcceptanceAdmission {
            verified,
            policies,
            owner_principal: &entry.attester.principal,
            attester_key: &attester_key,
            origin_node_key: &origin_node_key,
            origin_site_id: &entry.attester.origin_site_id,
            release_tombstone_key: Some(&tombstone_key),
            issuer: RemoteQualificationAcceptanceIssuer::ProfileGeneration {
                generation_digest,
                attester_principal: entry.attester.principal.clone(),
            },
        },
        now,
    )?;
    Ok(ProfileTestimonyAcceptance::Accepted(accepted))
}

/// The one `runtime_products` entry that names this testimony exactly, read
/// from the testimony's own body before any signature is checked. A body that
/// does not decode matches nothing. Entries for different slots may name the
/// same product; they must then pin the same policies, or the profile is
/// ambiguous and refused.
fn profile_entry_for_testimony<'a>(
    policy: &'a RuntimeProductsPolicy,
    testimony: &Attestation,
) -> anyhow::Result<Option<&'a RuntimeProductEntry>> {
    if policy.entries.is_empty() {
        return Ok(None);
    }
    let Ok(body) = RemoteQualificationTestimonyBody::from_value(&testimony.evidence) else {
        return Ok(None);
    };
    if body.lane != QualificationLane::Product {
        return Ok(None);
    }
    let Ok(evidence) =
        ProductQualificationEvidence::from_attestation(&body.qualification_attestation)
    else {
        return Ok(None);
    };
    let mut matching = policy
        .entries
        .iter()
        .filter(|entry| profile_entry_matches(entry, &testimony.issuer, &body, &evidence));
    let Some(first) = matching.next() else {
        return Ok(None);
    };
    for other in matching {
        ensure!(
            other.acceptance_policy_digest == first.acceptance_policy_digest
                && other.qualification_policy_digest == first.qualification_policy_digest,
            "node runtime_products entries for `{}` and `{}` name the same testimony under different policy digests",
            first.slot_id,
            other.slot_id
        );
    }
    Ok(Some(first))
}

/// Exact match of one entry against a product-lane testimony: the attester
/// and its origin site, the qualified witness and qualification, and the
/// acceptance and qualification policy refs.
fn profile_entry_matches(
    entry: &RuntimeProductEntry,
    testimony_issuer: &str,
    body: &RemoteQualificationTestimonyBody,
    evidence: &ProductQualificationEvidence,
) -> bool {
    body.lane == QualificationLane::Product
        && entry.attester.principal == testimony_issuer
        && entry.attester.origin_site_id == body.origin_site_id
        && entry.product.witness_hash == evidence.product_witness_hash
        && entry.product.qualification_hash == body.qualification_attestation_hash
        && entry.acceptance_policy_ref == body.acceptance_policy_ref
        && entry.qualification_policy_ref == evidence.policy_source.canonical_ref
}

/// Whether the applied `runtime_products` policy still names this profile
/// acceptance exactly: some entry matches the testimony it carries (attester,
/// origin site, witness, qualification and policy refs) and also pins the keys
/// and the acceptance and qualification policy digests the acceptance
/// recorded. An acceptance the applied generation no longer names (the entry
/// was dropped, or any of those fields changed) is lapsed: inert, and a launch
/// that selects it is refused. Pure; reads no state.
pub fn profile_acceptance_is_current(
    policy: &RuntimeProductsPolicy,
    evidence: &RemoteQualificationAcceptanceEvidence,
) -> anyhow::Result<bool> {
    let body = RemoteQualificationTestimonyBody::from_value(&evidence.testimony.evidence)?;
    let product = ProductQualificationEvidence::from_attestation(&body.qualification_attestation)?;
    let qualification_digest = qualification_policy_digest(&product.policy_source)?;
    Ok(policy.entries.iter().any(|entry| {
        profile_entry_matches(entry, &evidence.testimony.issuer, &body, &product)
            && entry.attester_verifying_key == evidence.attester_verifying_key
            && entry.origin_node_verifying_key == evidence.origin_node_verifying_key
            && entry.acceptance_policy_digest == evidence.acceptance_policy_digest
            && entry.qualification_policy_digest == qualification_digest
    }))
}

/// The entry is the one pin of the attester. An acceptance policy that also
/// lists attesters must list exactly the entry's attester and origin site;
/// any difference is a typed policy refusal, never a second source of trust.
fn require_policy_attesters_equal_entry(
    policy: &ryeos_state::external_content::products::qualification_testimony::RemoteQualificationAcceptancePolicy,
    entry: &RuntimeProductEntry,
) -> anyhow::Result<()> {
    if policy.trusted_attesters.is_empty() || policy.trusted_attesters == [entry.attester.clone()] {
        return Ok(());
    }
    Err(QualificationRefused::policy_denied(
        "remote qualification acceptance policy lists attesters that differ from the node runtime_products entry's attester",
    ))
}

/// The entry was chosen from the unverified body; the verified testimony must
/// still be exactly what it names.
fn require_profile_entry_match(
    entry: &RuntimeProductEntry,
    verified: &VerifiedRemoteQualificationTestimony,
) -> anyhow::Result<()> {
    ensure!(
        profile_entry_matches(
            entry,
            &verified.testimony.issuer,
            &verified.body,
            verified.evidence.product()?,
        ),
        "verified remote qualification testimony differs from the node runtime_products entry"
    );
    Ok(())
}

/// Neither the attester key nor the origin node key the entry pins may be
/// revoked in this node's trust registry. A key the registry does not hold
/// is not revoked.
fn require_unrevoked_profile_keys(
    trust_store: &ryeos_engine::trust::TrustStore,
    entry: &RuntimeProductEntry,
) -> anyhow::Result<()> {
    require_keys_unrevoked(
        trust_store,
        &entry.attester_key()?,
        &entry.origin_node_key()?,
    )
}

/// The same check for any attester and origin node key pair.
fn require_keys_unrevoked(
    trust_store: &ryeos_engine::trust::TrustStore,
    attester_key: &lillux::crypto::VerifyingKey,
    origin_node_key: &lillux::crypto::VerifyingKey,
) -> anyhow::Result<()> {
    for (label, key) in [("attester", attester_key), ("origin node", origin_node_key)] {
        let fingerprint = lillux::crypto::fingerprint(key);
        if trust_store
            .signer(&fingerprint)
            .is_some_and(|record| record.status == ryeos_engine::trust::SignerStatus::Revoked)
        {
            bail!(
                "remote qualification {label} key {fingerprint} is revoked in this node's trust registry"
            );
        }
    }
    Ok(())
}

/// An operator released this coordinate from this attester and origin site;
/// no profile generation may admit it again.
fn require_no_release_tombstone(state: &AppState, tombstone_key: &str) -> anyhow::Result<()> {
    let tombstone = state.state_store.with_state_db(|db| {
        db.read_generic_head_ref(
            REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_HEAD_NAMESPACE,
            tombstone_key,
        )
    })?;
    ensure!(
        tombstone.is_none(),
        "an operator released this remote qualification coordinate from this attester and origin site; only an operator acceptance can admit it again"
    );
    Ok(())
}

/// What [`release_acceptance`] recorded.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AcceptanceRelease {
    /// The tombstone head key for the coordinate, attester and origin site.
    pub key: String,
    pub tombstone: RemoteQualificationAcceptanceTombstone,
    /// True when the key was already released: the existing tombstone is
    /// returned and nothing was written.
    pub reused_existing: bool,
}

/// Blocking. Release a coordinate from one attester and origin site: write the
/// node-signed tombstone head that [`require_no_release_tombstone`] reads, so
/// no later profile generation admits that testimony again. `operator` is the
/// authenticated operator's `fp:` principal. Releasing an already released key
/// returns the existing tombstone and writes nothing.
pub fn release_acceptance(
    state: &AppState,
    operator: &str,
    coordinate_id: &str,
    attester_principal: &str,
    origin_site_id: &str,
    now: &str,
) -> anyhow::Result<AcceptanceRelease> {
    let key = RemoteQualificationAcceptanceTombstone::key(
        coordinate_id,
        attester_principal,
        origin_site_id,
    )?;
    let candidate = RemoteQualificationAcceptanceTombstone {
        schema: REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_SCHEMA.into(),
        coordinate_id: coordinate_id.to_owned(),
        attester_principal: attester_principal.to_owned(),
        origin_site_id: origin_site_id.to_owned(),
        released_by: operator.to_owned(),
        released_at: now.to_owned(),
    };
    candidate.validate()?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire remote qualification release permit: {error:#}")
        })?;
    let existing = ryeos_state::immutable_testimony::read_immutable_attestation_head(
        &authority,
        REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_HEAD_NAMESPACE,
        &key,
        &guard,
    )?;
    if let Some(head) = existing {
        ensure!(
            head.signer == state.identity.fingerprint(),
            "remote qualification release head is signed by a different node"
        );
        let value = load_exact_cas_object_with_cas(
            &authority.cas_store()?,
            &head.target_hash,
            MAX_REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_BYTES as u64,
        )?;
        let tombstone = RemoteQualificationAcceptanceTombstone::from_value(&value)?;
        ensure!(
            RemoteQualificationAcceptanceTombstone::key(
                &tombstone.coordinate_id,
                &tombstone.attester_principal,
                &tombstone.origin_site_id,
            )? == key,
            "remote qualification release head names a tombstone for another key"
        );
        return Ok(AcceptanceRelease {
            key,
            tombstone,
            reused_existing: true,
        });
    }
    let stored = authority
        .cas_store()?
        .put_object(&serde_json::to_value(&candidate)?)
        .context("store remote qualification release tombstone")?;
    state.state_store.with_state_db(|db| {
        db.write_generic_head_ref(
            REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_HEAD_NAMESPACE,
            &key,
            &stored.hash,
            &signer,
            &guard,
        )
    })?;
    Ok(AcceptanceRelease {
        key,
        tombstone: candidate,
        reused_existing: false,
    })
}

/// Digests a profile entry pins for the policies a testimony is judged under.
struct PinnedPolicyDigests<'a> {
    acceptance: &'a str,
    qualification: &'a str,
}

struct AdmittingPolicies {
    acceptance: RemoteQualificationAcceptancePolicy,
    acceptance_digest: String,
}

/// Resolve the receiver's acceptance policy and the origin's qualification
/// policy for a verified testimony and require the testimony to fit them.
/// When `pinned` is given, each policy must resolve to exactly the pinned
/// digest. Runs handler processes, so it must be called unguarded.
fn resolve_admitting_policies(
    state: &AppState,
    verified: &VerifiedRemoteQualificationTestimony,
    pinned: Option<PinnedPolicyDigests<'_>>,
) -> anyhow::Result<AdmittingPolicies> {
    let acceptance = resolve_acceptance_policy(state, &verified.body.acceptance_policy_ref)?;
    let acceptance_digest = acceptance.digest()?;
    if let Some(pinned) = &pinned {
        require_pinned_policy_digest(
            "remote qualification acceptance policy",
            &acceptance_digest,
            pinned.acceptance,
        )?;
    }
    acceptance.require_lane(verified.lane())?;
    let origin_policy =
        resolve_current_bundle_qualification_policy(state, &acceptance.qualification_policy_ref)?;
    if let Some(pinned) = &pinned {
        require_pinned_policy_digest(
            "remote qualification policy",
            &qualification_policy_digest(&origin_policy)?,
            pinned.qualification,
        )?;
    }
    require_origin_policy(
        &verified.evidence,
        &origin_policy,
        &acceptance.required_claims,
    )?;
    Ok(AdmittingPolicies {
        acceptance,
        acceptance_digest,
    })
}

fn require_pinned_policy_digest(label: &str, resolved: &str, pinned: &str) -> anyhow::Result<()> {
    ensure!(
        resolved == pinned,
        "{label} resolves to digest {resolved}, not the digest {pinned} the node runtime_products entry pins"
    );
    Ok(())
}

/// The digest a profile pins a qualification policy by: the canonical digest
/// of the resolved policy source, as a qualification coordinate records it.
fn qualification_policy_digest(
    source: &ProductQualificationPolicySource,
) -> anyhow::Result<String> {
    canonical_value_digest(&serde_json::to_value(source)?)
}

/// One verified testimony, its resolved policies and the authority the
/// acceptance is recorded under.
struct AcceptanceAdmission<'a> {
    verified: VerifiedRemoteQualificationTestimony,
    policies: AdmittingPolicies,
    /// The attester, as the owner of the received product and qualification.
    owner_principal: &'a str,
    attester_key: &'a lillux::crypto::VerifyingKey,
    origin_node_key: &'a lillux::crypto::VerifyingKey,
    /// The origin site the issuing authority binds the attester to.
    origin_site_id: &'a str,
    /// Checked again under the state guard, just before publication.
    release_tombstone_key: Option<&'a str>,
    issuer: RemoteQualificationAcceptanceIssuer,
}

/// Join the received product, admit the testimony under the resolved policy
/// and publish the node-signed acceptance at its coordinate. The acceptance is
/// idempotent per coordinate and a contradicting head is refused.
fn admit_and_publish_acceptance(
    state: &AppState,
    admission: AcceptanceAdmission<'_>,
    now: &str,
) -> anyhow::Result<TestimonyAcceptance> {
    let AcceptanceAdmission {
        verified,
        policies,
        owner_principal,
        attester_key,
        origin_node_key,
        origin_site_id,
        release_tombstone_key,
        issuer,
    } = admission;
    let policy = policies.acceptance;
    let testimony = &verified.testimony;
    let limits = closure_limits(state)?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let product_source = match verified.lane() {
        QualificationLane::Product => {
            let product_evidence = verified.evidence.product()?;
            let received_acceptance_hash = find_received_acceptance(
                state,
                &authority,
                &guard,
                limits,
                owner_principal,
                &product_evidence.product_witness_hash,
                origin_node_key,
            )?;
            let source = ProductWitnessSource::Received {
                acceptance_hash: received_acceptance_hash,
            };
            let product = load_product_source(
                state,
                &authority,
                &guard,
                limits,
                owner_principal,
                &product_evidence.product_witness_hash,
                &source,
                ProductSourceVerification::Fresh,
            )?;
            require_received_product_join(&product, product_evidence)?;
            Some(source)
        }
        QualificationLane::Content => None,
    };
    let accepted = admit(
        &policy,
        &verified.body.acceptance_policy_ref,
        &verified,
        origin_site_id,
        &policy.qualification_policy_ref,
        &policy.required_claims,
        now,
    )?;

    let evidence = RemoteQualificationAcceptanceEvidence {
        schema: REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_SCHEMA.into(),
        lane: verified.lane(),
        testimony: testimony.clone(),
        product_source,
        acceptance_policy_ref: verified.body.acceptance_policy_ref.clone(),
        acceptance_policy_digest: policies.acceptance_digest,
        attester_verifying_key: attester_key.to_bytes(),
        origin_node_verifying_key: origin_node_key.to_bytes(),
        accepted_claims: accepted.claims.clone(),
        rederived: verified.lane().rederived(),
        asserted: verified.lane().asserted(),
        issuer,
    };
    evidence.validate()?;
    let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let acceptance = Attestation::unsigned(
        testimony.subject_hash.clone(),
        REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM.into(),
        REMOTE_QUALIFICATION_ACCEPTANCE_POLICY.into(),
        now.to_owned(),
        testimony.expires_at.clone(),
        serde_json::to_value(&evidence)?,
    )
    .sign(&signer)?;

    if let Some(tombstone_key) = release_tombstone_key {
        require_no_release_tombstone(state, tombstone_key)?;
    }
    let node_key = *state.identity.verifying_key();
    // A coordinate is accepted once. A testimony signed again for it, or the
    // same testimony under an edited policy, is refused here with the
    // incumbent named; re-qualification is the remedy, not a supersede.
    if let Some(head) = ryeos_state::immutable_testimony::read_immutable_attestation_head(
        &authority,
        REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE,
        &accepted.coordinate_id,
        &guard,
    )? {
        let incumbent = load_acceptance_attestation(&authority, limits, &head.target_hash)?;
        let incumbent = verify_acceptance_attestation(&incumbent, &node_key)?;
        ensure!(
            incumbent.evidence == evidence,
            "a different remote qualification testimony or acceptance policy is already accepted at coordinate {} as acceptance {}; accepted testimony is immutable at its coordinate, so re-qualification at the origin is the remedy, not a re-signed testimony",
            accepted.coordinate_id,
            incumbent.hash
        );
    }
    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire remote qualification acceptance permit: {error:#}")
        })?;
    let (loaded, reused_existing) =
        ryeos_state::immutable_testimony::publish_immutable_attestation(
            &authority,
            REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE,
            &accepted.coordinate_id,
            &acceptance,
            &signer,
            &guard,
            |candidate| verify_acceptance_attestation(candidate, &node_key),
            |hash| {
                let attestation = load_acceptance_attestation(&authority, limits, hash)?;
                let loaded = verify_acceptance_attestation(&attestation, &node_key)?;
                Ok((attestation, loaded))
            },
        )?;
    Ok(TestimonyAcceptance {
        testimony_hash: verified.testimony_hash,
        acceptance_hash: loaded.hash,
        coordinate_id: accepted.coordinate_id,
        reused_existing,
    })
}

/// Everything a current acceptance must satisfy that depends on neither the
/// caller nor a grant. The operator verifiers and the profile verifier each
/// read their own keys, grant and expected digests, then hand them here.
struct CurrentAcceptanceCheck<'a> {
    state: &'a AppState,
    loaded: &'a LoadedAcceptance,
    /// The keys the retained testimony is re-verified with now.
    attester_key: &'a lillux::crypto::VerifyingKey,
    origin_node_key: &'a lillux::crypto::VerifyingKey,
    /// The origin site `admit` requires the testimony to come from.
    origin_site_id: &'a str,
    acceptance_policy: &'a RemoteQualificationAcceptancePolicy,
    /// The digest the resolved acceptance policy must still have: the one
    /// recorded at acceptance on the operator path, the entry's pin on the
    /// profile path.
    expected_acceptance_policy_digest: &'a str,
    origin_policy: &'a ProductQualificationPolicySource,
    /// The digest the resolved qualification policy must have, when a profile
    /// entry pins one.
    expected_qualification_policy_digest: Option<&'a str>,
    qualification_policy_ref: &'a str,
    required_claims: &'a [String],
    /// The received product the testimony is joined to; the content lane has
    /// none.
    received_product: Option<&'a VerifiedProductWitness>,
    /// Checks only the profile path applies. The operator path leaves it
    /// `None`: an operator's acceptance ignores release tombstones and the
    /// trust registry's revocations.
    profile_guards: Option<ProfileAcceptanceGuards<'a>>,
    now: &'a str,
}

/// A key the node's trust registry has revoked, or a release tombstone for the
/// coordinate, attester and origin site, refuses a profile acceptance.
struct ProfileAcceptanceGuards<'a> {
    trust_store: &'a ryeos_engine::trust::TrustStore,
    tombstone_key: &'a str,
}

/// Check a loaded, published acceptance against the policies now in force.
/// In order: the acceptance policy is the digest expected; `before_verify`
/// (the caller's grant reads); the profile guards when present; the retained
/// testimony re-verified with the given keys; `after_verify` (the caller's
/// binding or ownership checks); the qualification policy is the digest
/// expected; the product join; the origin's policy; and admission, which
/// enforces expiry, age, skew, claims and verifier identity. The caller has
/// already established that the acceptance is the published head.
fn require_current_acceptance(
    check: CurrentAcceptanceCheck<'_>,
    before_verify: impl FnOnce() -> anyhow::Result<()>,
    after_verify: impl FnOnce(&VerifiedRemoteQualificationTestimony) -> anyhow::Result<()>,
) -> anyhow::Result<VerifiedRemoteQualificationTestimony> {
    check
        .acceptance_policy
        .require_unchanged_since_acceptance(check.expected_acceptance_policy_digest)?;
    before_verify()?;
    if let Some(guards) = &check.profile_guards {
        require_keys_unrevoked(
            guards.trust_store,
            check.attester_key,
            check.origin_node_key,
        )?;
        require_no_release_tombstone(check.state, guards.tombstone_key)?;
    }
    let live = verify_remote_qualification_testimony(
        &check.loaded.evidence.testimony,
        check.attester_key,
        check.origin_node_key,
    )?;
    after_verify(&live)?;
    if let Some(expected) = check.expected_qualification_policy_digest {
        require_pinned_policy_digest(
            "remote qualification policy",
            &qualification_policy_digest(check.origin_policy)?,
            expected,
        )?;
    }
    if let Some(product) = check.received_product {
        require_received_product_join(product, live.evidence.product()?)?;
    }
    require_origin_policy(&live.evidence, check.origin_policy, check.required_claims)?;
    admit(
        check.acceptance_policy,
        &check.loaded.evidence.acceptance_policy_ref,
        &live,
        check.origin_site_id,
        check.qualification_policy_ref,
        check.required_claims,
        check.now,
    )?;
    Ok(live)
}

/// What a runtime product slot's profile acceptance proved, from a fresh
/// verification against the profile entry's own keys and policy digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRuntimeAcceptance {
    pub acceptance_hash: String,
    pub product_witness_hash: String,
    pub qualification_hash: String,
    /// The manifest of the received product, as a product selection pins it.
    pub manifest_hash: String,
    pub coordinate_id: String,
}

/// Whether a loaded acceptance is a profile acceptance for exactly this entry:
/// the attester, origin site, witness, qualification and policy refs. The
/// keys it recorded are compared separately so a changed key is its own
/// refusal.
fn profile_acceptance_names_entry(entry: &RuntimeProductEntry, loaded: &LoadedAcceptance) -> bool {
    matches!(
        loaded.evidence.issuer,
        RemoteQualificationAcceptanceIssuer::ProfileGeneration { .. }
    ) && loaded.evidence.lane == QualificationLane::Product
        && loaded.verified.evidence.product().is_ok_and(|evidence| {
            profile_entry_matches(
                entry,
                &loaded.verified.testimony.issuer,
                &loaded.verified.body,
                evidence,
            )
        })
}

/// The one profile acceptance that names this entry. The coordinate cannot be
/// computed from the entry's fields, so the published heads are listed and
/// filtered.
fn find_profile_acceptance(
    state: &AppState,
    authority: &PinnedStateAuthority,
    limits: ObjectClosureLimits,
    entry: &RuntimeProductEntry,
) -> anyhow::Result<LoadedAcceptance> {
    let heads = state.state_store.with_state_db(|db| {
        db.list_generic_head_refs(REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE)
    })?;
    let node_key = *state.identity.verifying_key();
    let mut matching = Vec::new();
    for head in heads {
        if head.signer != state.identity.fingerprint() {
            continue;
        }
        // Another coordinate's acceptance, or one that no longer verifies, is
        // not a candidate for this entry.
        let Ok(attestation) = load_acceptance_attestation(authority, limits, &head.target_hash)
        else {
            continue;
        };
        let Ok(loaded) = verify_acceptance_attestation(&attestation, &node_key) else {
            continue;
        };
        if loaded.hash == head.target_hash && profile_acceptance_names_entry(entry, &loaded) {
            matching.push(loaded);
        }
    }
    let description = format!(
        "slot `{}` of `{}` for attester {} at origin site {}",
        entry.slot_id,
        entry.runtime_item_ref,
        entry.attester.principal,
        entry.attester.origin_site_id
    );
    let found = matching.pop().ok_or_else(|| {
        profile_acceptance_refused(
            RUNTIME_PRODUCT_ACCEPTANCE_MISSING,
            format!("no profile acceptance names {description}"),
        )
    })?;
    if !matching.is_empty() {
        return Err(profile_acceptance_refused(
            RUNTIME_PRODUCT_ACCEPTANCE_AMBIGUOUS,
            format!(
                "{} profile acceptances name {description}",
                matching.len() + 1
            ),
        ));
    }
    Ok(found)
}

/// The keys the acceptance recorded must be the keys the entry pins now.
fn require_acceptance_keys_match_entry(
    evidence: &RemoteQualificationAcceptanceEvidence,
    entry: &RuntimeProductEntry,
) -> anyhow::Result<()> {
    if evidence.attester_verifying_key != entry.attester_verifying_key
        || evidence.origin_node_verifying_key != entry.origin_node_verifying_key
    {
        return Err(profile_acceptance_refused(
            RUNTIME_PRODUCT_KEYS_CHANGED,
            format!(
                "the keys node runtime_products pins for slot `{}` of `{}` are not the keys its acceptance recorded; the testimony must be accepted again under the current profile",
                entry.slot_id, entry.runtime_item_ref
            ),
        ));
    }
    Ok(())
}

/// Fresh check, at launch or selection, that the applied profile's entry for a
/// runtime slot still stands on a profile-issued acceptance. The acceptance is
/// found from the entry alone and the testimony is re-verified with the
/// entry's own keys; no grant, remote pin or caller identity is read. Runs
/// handler processes, so it must be called unguarded.
pub(crate) fn verify_current_profile_runtime_acceptance(
    state: &AppState,
    runtime_item_ref: &str,
    slot_id: &str,
    entry: &RuntimeProductEntry,
    now: &str,
) -> anyhow::Result<ProfileRuntimeAcceptance> {
    ensure!(
        entry.runtime_item_ref == runtime_item_ref && entry.slot_id == slot_id,
        "node runtime_products entry names another runtime slot"
    );
    require_unguarded_resolution("profile runtime product acceptance check")?;
    let attester_key = entry.attester_key()?;
    let origin_node_key = entry.origin_node_key()?;
    let limits = closure_limits(state)?;
    let authority = state.state_store.pinned_state_authority()?;
    let candidate = find_profile_acceptance(state, &authority, limits, entry)?;
    require_acceptance_keys_match_entry(&candidate.evidence, entry)?;
    ensure!(
        candidate.evidence.acceptance_policy_digest == entry.acceptance_policy_digest,
        "remote qualification acceptance was made under a different acceptance policy than the node runtime_products entry pins"
    );
    let owner_principal = entry.attester.principal.as_str();
    let acceptance_policy = resolve_acceptance_policy(state, &entry.acceptance_policy_ref)?;
    let origin_policy = resolve_current_bundle_qualification_policy(
        state,
        &acceptance_policy.qualification_policy_ref,
    )?;
    let (loaded, product) = with_state_guard(&authority, |guard| {
        read_published_acceptance(
            state,
            &authority,
            guard,
            limits,
            owner_principal,
            &candidate.hash,
        )
    })?;
    ensure!(
        loaded.evidence == candidate.evidence,
        "remote qualification acceptance changed while it was read"
    );
    let product = product.context("remote product acceptance has no received product")?;
    let tombstone_key = RemoteQualificationAcceptanceTombstone::key(
        &loaded.verified.coordinate_id,
        &entry.attester.principal,
        &entry.attester.origin_site_id,
    )?;
    let live = require_current_acceptance(
        CurrentAcceptanceCheck {
            state,
            loaded: &loaded,
            attester_key: &attester_key,
            origin_node_key: &origin_node_key,
            origin_site_id: &entry.attester.origin_site_id,
            acceptance_policy: &acceptance_policy,
            expected_acceptance_policy_digest: &entry.acceptance_policy_digest,
            origin_policy: &origin_policy,
            expected_qualification_policy_digest: Some(&entry.qualification_policy_digest),
            qualification_policy_ref: &acceptance_policy.qualification_policy_ref,
            required_claims: &acceptance_policy.required_claims,
            received_product: Some(&product),
            profile_guards: Some(ProfileAcceptanceGuards {
                trust_store: &state.engine.trust_store,
                tombstone_key: &tombstone_key,
            }),
            now,
        },
        || Ok(()),
        |live| {
            require_profile_entry_match(entry, live)?;
            ensure!(
                live.evidence.owner_principal() == entry.attester.principal,
                "remote qualification belongs to another owner"
            );
            Ok(())
        },
    )?;
    // The acceptance and its product must still be the same after the
    // unguarded policy resolution above.
    let (current, current_product) = with_state_guard(&authority, |guard| {
        read_published_acceptance(
            state,
            &authority,
            guard,
            limits,
            owner_principal,
            &candidate.hash,
        )
    })?;
    ensure!(
        current.hash == loaded.hash
            && current_product.map(|current| current.attestation_hash)
                == Some(product.attestation_hash.clone()),
        "remote qualification acceptance changed while its policy was re-resolved"
    );
    Ok(ProfileRuntimeAcceptance {
        acceptance_hash: loaded.hash,
        product_witness_hash: live.evidence.product()?.product_witness_hash.clone(),
        qualification_hash: live.body.qualification_attestation_hash,
        manifest_hash: product.evidence.manifest_hash,
        coordinate_id: live.coordinate_id,
    })
}

/// Fresh launch check for a binding that selects a remote testimony. It
/// re-reads the attester's current grant, the published acceptance, the
/// receiver's acceptance policy and the origin's qualification policy, and
/// re-admits the testimony. It never runs a verifier.
pub(crate) fn verify_current_remote_runtime_testimony(
    state: &AppState,
    binding: &ExternalRuntimeQualificationBinding,
    expected_manifest_hash: &str,
) -> anyhow::Result<VerifiedRemoteRuntimeTestimony> {
    binding.validate()?;
    ensure!(
        lillux::valid_hash(expected_manifest_hash),
        "external runtime manifest must be a canonical hash"
    );
    let remote = binding
        .remote_testimony
        .as_ref()
        .context("runtime qualification selects no remote testimony")?;
    require_unguarded_resolution("remote qualification testimony check")?;
    let grant = current_attester_grant(state, &binding.owner_principal)?;
    let policy_ref = binding
        .qualification
        .policy_ref
        .as_deref()
        .context("external runtime qualification has no signed policy")?;
    let acceptance_policy = resolve_acceptance_policy(state, &remote.acceptance_policy_ref)?;
    let origin_policy = resolve_current_bundle_qualification_policy(state, policy_ref)?;
    let limits = closure_limits(state)?;
    let authority = state.state_store.pinned_state_authority()?;
    let (loaded, product) = with_state_guard(&authority, |guard| {
        read_published_acceptance(
            state,
            &authority,
            guard,
            limits,
            &binding.owner_principal,
            &remote.acceptance_hash,
        )
    })?;
    require_selectable_acceptance(&loaded.evidence)?;
    ensure!(
        loaded.evidence.acceptance_policy_ref == remote.acceptance_policy_ref,
        "remote qualification acceptance was made under a different policy"
    );
    ensure!(
        loaded.evidence.lane == QualificationLane::Product,
        "remote qualification acceptance is not a product acceptance"
    );
    let origin_node_key = loaded.evidence.origin_node_key()?;
    let now = lillux::time::iso8601_now();
    // The live grant keys re-verify the testimony: a rotated or revoked
    // attester or origin node key stops launches here even though the
    // retained keys still verify.
    let live = require_current_acceptance(
        CurrentAcceptanceCheck {
            state,
            loaded: &loaded,
            attester_key: &grant.key,
            origin_node_key: &origin_node_key,
            origin_site_id: &grant.origin_site_id,
            acceptance_policy: &acceptance_policy,
            expected_acceptance_policy_digest: &loaded.evidence.acceptance_policy_digest,
            origin_policy: &origin_policy,
            expected_qualification_policy_digest: None,
            qualification_policy_ref: policy_ref,
            required_claims: &binding.qualification.required_claims,
            received_product: product.as_ref(),
            profile_guards: None,
            now: &now,
        },
        || {
            product
                .as_ref()
                .context("remote product acceptance has no received product")?;
            require_current_origin_node_grant(state, &origin_node_key, &grant.origin_site_id)
        },
        |live| {
            let live_evidence = live.evidence.product()?;
            ensure!(
                live.body.qualification_attestation_hash == binding.attestation_hash
                    && live.testimony.issuer == binding.owner_principal
                    && live_evidence.result.subject_manifest_hash == expected_manifest_hash,
                "remote qualification differs from the signed runtime binding"
            );
            Ok(())
        },
    )?;
    let product = product.context("remote product acceptance has no received product")?;
    let live_evidence = live.evidence.product()?;
    // The acceptance and its product must still be the same after the
    // unguarded policy resolution above.
    let (current, current_product) = with_state_guard(&authority, |guard| {
        read_published_acceptance(
            state,
            &authority,
            guard,
            limits,
            &binding.owner_principal,
            &remote.acceptance_hash,
        )
    })?;
    ensure!(
        current.hash == loaded.hash
            && current_product.map(|current| current.attestation_hash)
                == Some(product.attestation_hash.clone()),
        "remote qualification acceptance changed while its policy was re-resolved"
    );
    let live_evidence = live_evidence.clone();
    Ok(VerifiedRemoteRuntimeTestimony {
        acceptance_hash: loaded.hash,
        acceptance: loaded.evidence,
        qualification_attestation_hash: live.body.qualification_attestation_hash,
        evidence: live_evidence,
    })
}

/// Fresh product-selection check for a remote testimony accepted under local
/// policy. It re-reads the selecting operator's current attester grant, the
/// published acceptance, the receiver's acceptance policy and the origin's
/// qualification policy, and re-admits the testimony. It never runs the
/// origin's verifier, never re-derives the origin's execution and never
/// publishes anything: what only the origin could observe stays the origin's
/// testimony, returned unmodified beside the retained acceptance that lets
/// recovery re-authenticate it without current grants.
///
/// What the receiver can establish without the origin's execution is done
/// here: the selected product is the received product the testimony proves,
/// the current signed relationship and policy still accept the testimony's
/// claims, the verifier is the identity this node resolves for it, and the
/// consumer content the origin qualified is, apart from node-local cache
/// identity, the content this node would run. `context` is the selecting
/// operator's admitted authority and must be the testimony's attester.
pub(crate) fn verify_current_remote_selection_testimony(
    state: &AppState,
    context: &HandlerContext,
    authority: &PinnedStateAuthority,
    limits: ObjectClosureLimits,
    selector: &ProductSelection,
    relationship: &ProductRelationship,
    product: &VerifiedProductWitness,
) -> anyhow::Result<(
    AdmittedProductQualification,
    RetainedRemoteQualificationTestimony,
)> {
    selector.validate()?;
    let remote = selector
        .remote_testimony
        .as_ref()
        .context("product selection names no remote testimony")?;
    let (Some(policy_ref), Some(qualification_hash)) = (
        relationship.qualification.policy_ref.as_deref(),
        selector.qualification_hash.as_deref(),
    ) else {
        return Err(selection_refused(
            "a remote product testimony requires a signed qualification policy and its hash",
        ));
    };
    require_unguarded_resolution("remote product testimony selection check")?;
    let owner_principal = product.evidence.owner_principal.as_str();
    if owner_principal != context.fingerprint {
        return Err(selection_refused(
            "the remote product testimony's attester is not the selecting operator",
        ));
    }
    let grant = current_attester_grant(state, owner_principal)?;
    let acceptance_policy = resolve_acceptance_policy(state, &remote.acceptance_policy_ref)?;
    acceptance_policy.require_lane(QualificationLane::Product)?;
    let origin_policy = resolve_current_bundle_qualification_policy(state, policy_ref)?;
    let (loaded, accepted_product) = with_state_guard(authority, |guard| {
        read_published_acceptance(
            state,
            authority,
            guard,
            limits,
            owner_principal,
            &remote.acceptance_hash,
        )
    })?;
    require_selectable_acceptance(&loaded.evidence)?;
    if loaded.evidence.acceptance_policy_ref != remote.acceptance_policy_ref {
        return Err(selection_refused(
            "remote qualification acceptance was made under a different policy",
        ));
    }
    if loaded.evidence.lane != QualificationLane::Product {
        return Err(selection_refused(
            "remote qualification acceptance is not a product acceptance",
        ));
    }
    let origin_node_key = loaded.evidence.origin_node_key()?;
    let now = lillux::time::iso8601_now();
    // The live grant keys re-verify the testimony: a rotated or revoked
    // attester or origin node key stops selection here even though the
    // retained keys still verify.
    let live = require_current_acceptance(
        CurrentAcceptanceCheck {
            state,
            loaded: &loaded,
            attester_key: &grant.key,
            origin_node_key: &origin_node_key,
            origin_site_id: &grant.origin_site_id,
            acceptance_policy: &acceptance_policy,
            expected_acceptance_policy_digest: &loaded.evidence.acceptance_policy_digest,
            origin_policy: &origin_policy,
            expected_qualification_policy_digest: None,
            qualification_policy_ref: policy_ref,
            required_claims: &relationship.qualification.required_claims,
            received_product: Some(product),
            profile_guards: None,
            now: &now,
        },
        || {
            let accepted_product = accepted_product
                .as_ref()
                .context("remote product acceptance has no received product")?;
            if accepted_product.attestation_hash != product.attestation_hash {
                return Err(selection_refused(
                    "remote qualification acceptance names a different received product",
                ));
            }
            require_current_origin_node_grant(state, &origin_node_key, &grant.origin_site_id)
        },
        |live| {
            if live.testimony.issuer != context.fingerprint {
                return Err(selection_refused(
                    "the remote product testimony's attester is not the selecting operator",
                ));
            }
            if live.body.qualification_attestation_hash != qualification_hash {
                return Err(selection_refused(
                    "remote product testimony differs from the selected qualification",
                ));
            }
            require_selected_source_is_accepted(&selector.witness_source, &loaded.evidence)
        },
    )?;
    let evidence = live.evidence.product()?;
    require_testimony_consumer_content(evidence)?;
    if let Some(consumer_context) = &origin_policy.policy.consumer_execution_context {
        consumer_context.validate_relationship_consumer(&relationship.consumer)?;
    }
    relationship.validate_compatible_product_evidence(&product.evidence)?;
    // The verifier ran on the origin, never here. Which verifier this node
    // trusts is the operator's signed acceptance policy: `admit` above requires
    // the evidence's verifier definition and artifact digests to be listed in
    // it, and `require_origin_policy` pins the verifier ref and parameters
    // through the byte-identical signed qualification policy. Re-deriving the
    // origin's artifact identity here is not possible: it binds the origin's
    // own product selections and pinned project snapshot, which a controller
    // never holds.
    require_current_consumer_content_for_selection(
        state,
        authority,
        limits,
        &origin_policy,
        relationship,
        evidence,
        &product.evidence.manifest_hash,
        QualificationOrigin::Remote,
    )?;
    // The acceptance and its product must still be the same after the
    // unguarded resolution above.
    let (current, current_product) = with_state_guard(authority, |guard| {
        read_published_acceptance(
            state,
            authority,
            guard,
            limits,
            owner_principal,
            &remote.acceptance_hash,
        )
    })?;
    ensure!(
        current.hash == loaded.hash
            && current_product.map(|current| current.attestation_hash)
                == Some(product.attestation_hash.clone()),
        "remote qualification acceptance changed while its policy was re-resolved"
    );
    let admitted = AdmittedProductQualification {
        attestation_hash: live.body.qualification_attestation_hash.clone(),
        evidence: evidence.clone(),
    };
    Ok((
        admitted,
        RetainedRemoteQualificationTestimony {
            acceptance_hash: loaded.hash,
            acceptance: loaded.evidence,
        },
    ))
}

/// Fresh launch check for a content binding that selects a remote testimony.
/// It re-reads the attester's current grant, the published acceptance, the
/// receiver's acceptance policy and the origin's qualification policy, and
/// re-admits the testimony. It never runs a verifier. What acceptance left to
/// use is done here: this node's own activation is prepared freshly and its
/// subject must equal the origin's in portable form, with the same policy,
/// claims, producer recipes and verifier, so the content the controller will
/// run is the content that was qualified. The binding's activation ref is
/// thereby rebound to the origin's activation program, not taken on the
/// attester's word. `context` is the attester's admitted authority.
pub(crate) fn verify_current_remote_runtime_content_testimony(
    state: &AppState,
    context: &HandlerContext,
    binding: &ExternalRuntimeContentQualificationBinding,
    expected_manifest_hash: &str,
) -> anyhow::Result<VerifiedRemoteRuntimeContentTestimony> {
    binding.validate()?;
    ensure!(
        lillux::valid_hash(expected_manifest_hash),
        "external runtime content manifest must be a canonical hash"
    );
    let remote = binding
        .remote_testimony
        .as_ref()
        .context("runtime content qualification selects no remote testimony")?;
    require_unguarded_resolution("remote content qualification testimony check")?;
    let grant = current_attester_grant(state, &binding.owner_principal)?;
    let acceptance_policy = resolve_acceptance_policy(state, &remote.acceptance_policy_ref)?;
    let policy_ref = acceptance_policy.qualification_policy_ref.as_str();
    let origin_policy = resolve_current_bundle_qualification_policy(state, policy_ref)?;
    let limits = closure_limits(state)?;
    let authority = state.state_store.pinned_state_authority()?;
    let (loaded, product) = with_state_guard(&authority, |guard| {
        read_published_acceptance(
            state,
            &authority,
            guard,
            limits,
            &binding.owner_principal,
            &remote.acceptance_hash,
        )
    })
    .map_err(content_acceptance_refusal)?;
    ensure!(
        loaded.evidence.acceptance_policy_ref == remote.acceptance_policy_ref,
        "remote qualification acceptance was made under a different policy"
    );
    ensure!(
        loaded.evidence.lane == QualificationLane::Content && product.is_none(),
        "remote qualification acceptance is not a content acceptance"
    );
    acceptance_policy
        .require_unchanged_since_acceptance(&loaded.evidence.acceptance_policy_digest)?;
    let origin_node_key = loaded.evidence.origin_node_key()?;
    require_current_origin_node_grant(state, &origin_node_key, &grant.origin_site_id)?;
    let live = verify_remote_qualification_testimony(
        &loaded.evidence.testimony,
        &grant.key,
        &origin_node_key,
    )?;
    let live_evidence = live.evidence.content()?;
    let QualificationSubject::ActivatedContent { content } = &live_evidence.purpose.subject else {
        bail!("remote content qualification has no activated content subject");
    };
    ensure!(
        live.body.qualification_attestation_hash == binding.attestation_hash
            && live.coordinate_id == binding.coordinate_id
            && live.testimony.issuer == binding.owner_principal
            && live.body.activation_ref.as_deref() == Some(binding.activation_ref.as_str()),
        "remote content qualification differs from the signed runtime binding"
    );
    // Acceptance proved the origin's attestation and the receiver's policy.
    // Whether this node's own activation of the content is the qualified
    // content is established here: the receiver prepares its own activation
    // and compares it with the sealed purpose in portable form. The content
    // comparison comes first, so a different release is named as such rather
    // than as one of its consequences.
    let receiver_source = prepare_receiver_source(
        state,
        context,
        &binding.activation_ref,
        &content.declaration_id,
    )?;
    receiver_source
        .validate_remote_purpose(&live_evidence.purpose, state.identity.fingerprint())?;
    ensure!(
        receiver_source.subject.manifest_hash == expected_manifest_hash
            && live_evidence.result.subject_manifest_hash == expected_manifest_hash,
        "remote content qualification differs from the signed runtime binding"
    );
    if live_evidence.purpose.policy_source != origin_policy {
        return Err(RemoteContentTestimonyRefusal::policy_differs(
            &live_evidence.purpose.policy_source,
            &live_evidence.purpose.required_claims,
            &origin_policy,
            &receiver_source.allowance.required_claims,
        )
        .into());
    }
    require_origin_policy(&live.evidence, &origin_policy, &binding.required_claims)?;
    admit(
        &acceptance_policy,
        &remote.acceptance_policy_ref,
        &live,
        &grant.origin_site_id,
        policy_ref,
        &binding.required_claims,
        &lillux::time::iso8601_now(),
    )?;
    let (current, current_product) = with_state_guard(&authority, |guard| {
        read_published_acceptance(
            state,
            &authority,
            guard,
            limits,
            &binding.owner_principal,
            &remote.acceptance_hash,
        )
    })?;
    ensure!(
        current.hash == loaded.hash && current_product.is_none(),
        "remote content qualification acceptance changed while it was re-resolved"
    );
    let live_evidence = live_evidence.clone();
    Ok(VerifiedRemoteRuntimeContentTestimony {
        acceptance_hash: loaded.hash,
        acceptance: loaded.evidence,
        coordinate_id: live.coordinate_id,
        qualification_attestation_hash: live.body.qualification_attestation_hash,
        evidence: live_evidence,
        receiver_source,
    })
}

/// Recovery check for a retained remote testimony under the caller's CAS
/// guard. Only the retained keys and the signed acceptance are used: no
/// current grant, policy or wall-clock eligibility is reapplied. The product
/// is loaded with the acceptance's `Received` source, because the origin's
/// evidence names its own local capture.
pub(crate) fn verify_retained_remote_testimony_guarded(
    state: &AppState,
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    limits: ObjectClosureLimits,
    retained: &RetainedRemoteQualificationTestimony,
    proof: &AdmittedProductQualification,
    owner_principal: &str,
) -> anyhow::Result<VerifiedProductWitness> {
    retained.validate()?;
    authority.ensure_guard(guard)?;
    let loaded =
        load_acceptance_guarded(state, authority, guard, limits, &retained.acceptance_hash)?;
    require_selectable_acceptance(&loaded.evidence)?;
    ensure!(
        loaded.evidence == retained.acceptance
            && loaded.verified.evidence.product()? == &proof.evidence
            && loaded.verified.body.qualification_attestation_hash == proof.attestation_hash
            && loaded.verified.testimony.issuer == owner_principal,
        "retained remote testimony differs from its authenticated acceptance"
    );
    let source = loaded
        .evidence
        .product_source
        .as_ref()
        .context("retained remote product testimony has no received product source")?;
    let product = load_product_source(
        state,
        authority,
        guard,
        limits,
        owner_principal,
        &proof.evidence.product_witness_hash,
        source,
        ProductSourceVerification::Retained,
    )?;
    require_received_product_join(&product, &proof.evidence)?;
    Ok(product)
}

/// Recovery check for a retained remote content testimony under the caller's
/// CAS guard, mirroring the product lane: only the retained keys and the
/// signed acceptance are used, with no current grant, policy, source or
/// wall-clock eligibility reapplied. The retained receiver join must name this
/// node, and the activation receipt it names must be this node's signed
/// record of the same activation program and consumer the origin qualified.
pub(crate) fn verify_retained_remote_content_testimony_guarded(
    state: &AppState,
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    limits: ObjectClosureLimits,
    retained: &RetainedExternalRuntimeContentQualification,
) -> anyhow::Result<()> {
    retained.validate()?;
    let remote = retained
        .remote_testimony
        .as_ref()
        .context("retained runtime content selects no remote testimony")?;
    authority.ensure_guard(guard)?;
    let loaded = load_acceptance_guarded(state, authority, guard, limits, &remote.acceptance_hash)?;
    ensure!(
        loaded.evidence == remote.acceptance
            && loaded.evidence.lane == QualificationLane::Content
            && loaded.verified.evidence.content()? == &retained.evidence
            && loaded.verified.body.qualification_attestation_hash == retained.attestation_hash
            && loaded.verified.coordinate_id == retained.coordinate_id
            && loaded.verified.body.activation_ref.as_deref()
                == Some(retained.activation_ref.as_str())
            && loaded.verified.testimony.issuer == retained.evidence.purpose.owner_fingerprint,
        "retained remote content testimony differs from its authenticated acceptance"
    );
    let join = retained
        .receiver_join
        .as_ref()
        .context("retained remote runtime content has no receiver join")?;
    ensure!(
        join.target_node_fingerprint == state.identity.fingerprint(),
        "retained remote runtime content was activated on another node"
    );
    let QualificationSubject::ActivatedContent { content } = &retained.evidence.purpose.subject
    else {
        bail!("retained remote content qualification has no activated content subject");
    };
    let value = load_exact_cas_object_with_cas(
        &authority.cas_store()?,
        &join.activation_receipt_hash,
        limits.max_object_bytes,
    )?;
    let receipt = ryeos_state::objects::ExternalContentActivationReceipt::from_value(&value)?;
    ensure!(
        receipt.node_fingerprint == state.identity.fingerprint()
            && receipt.activation_ref == retained.activation_ref
            && receipt.activation_program_digest == content.activation_program_digest
            && receipt.consumer_ref == content.consumer_ref
            && receipt
                .components
                .iter()
                .any(|component| component.id == content.declaration_id
                    && component.binding_hash == join.binding_hash),
        "retained receiver activation differs from the remote content it ran"
    );
    Ok(())
}

struct AttesterGrant {
    key: lillux::crypto::VerifyingKey,
    origin_site_id: String,
}

/// The attester must hold a current node-signed `remote_principal` grant. Its
/// key and configured origin site come from that grant alone.
fn current_attester_grant(state: &AppState, principal: &str) -> anyhow::Result<AttesterGrant> {
    let authority =
        crate::operator_authority::admitted_operator_authority_for_principal(state, principal)?;
    ensure!(
        authority.principal_class == AuthorizedKeyPrincipalClass::RemotePrincipal,
        "remote qualification attester must hold a remote_principal grant"
    );
    let fingerprint = principal
        .strip_prefix("fp:")
        .context("remote qualification attester is not a fingerprint principal")?;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )?
    .context("remote qualification attester grant was revoked")?;
    ensure!(
        grant.source_file_hash == authority.grant_digest,
        "remote qualification attester grant changed while it was read"
    );
    Ok(AttesterGrant {
        key: grant.public_key,
        origin_site_id: authority.origin_site_id,
    })
}

/// The origin node key retained at acceptance must still hold a current
/// node-signed `remote_node` grant for the attester's site.
fn require_current_origin_node_grant(
    state: &AppState,
    origin_node_key: &lillux::crypto::VerifyingKey,
    origin_site_id: &str,
) -> anyhow::Result<()> {
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &lillux::crypto::fingerprint(origin_node_key),
        &state.config.authorized_keys_dir,
        &state.identity,
    )?
    .context("remote qualification origin node grant was revoked")?;
    ensure!(
        grant.principal_class == AuthorizedKeyPrincipalClass::RemoteNode
            && grant.public_key == *origin_node_key
            && grant.configured_origin_site_id.as_deref() == Some(origin_site_id),
        "remote qualification origin node grant does not name the attester's site"
    );
    Ok(())
}

/// Resolve the receiver's signed acceptance policy from the trusted bundle
/// generation. Runs handler processes, so it must be called unguarded.
fn resolve_acceptance_policy(
    state: &AppState,
    policy_ref: &str,
) -> anyhow::Result<RemoteQualificationAcceptancePolicy> {
    state.engine.with_checked_bundle_generation(|generation| {
        let resolution =
            resolve_consumer_definition_in_generation(generation, policy_ref, "config")?;
        let value = resolution
            .composed
            .composed
            .get(ACCEPTANCE_POLICY_FIELD)
            .context("acceptance Config has no remote_qualification_acceptance_policy")?;
        RemoteQualificationAcceptancePolicy::from_value(value)
    })
}

/// The origin's recorded policy must be exactly what this node resolves for
/// the same ref now, and must still admit the claims the receiver requires.
/// The verifier identity is compared against itself because the receiver's
/// accepted-verifier digests, checked at admission, are what pin it.
fn require_origin_policy(
    evidence: &RemoteQualificationEvidence,
    current: &ProductQualificationPolicySource,
    required_claims: &[String],
) -> anyhow::Result<()> {
    match evidence {
        RemoteQualificationEvidence::Product(evidence) => evidence.validate_current_policy(
            current,
            &evidence.verifier.effective_definition_digest,
            required_claims,
        ),
        RemoteQualificationEvidence::Content(evidence) => {
            evidence.validate()?;
            current.validate()?;
            if &evidence.purpose.policy_source != current {
                return Err(QualificationRefused::stale(
                    "qualification no longer matches the exact current policy",
                ));
            }
            evidence
                .result
                .validate_claims_for(&current.policy, required_claims)
        }
    }
}

/// The selection must name the received product the acceptance recorded, not
/// any other source of the same witness.
fn require_selected_source_is_accepted(
    selected: &ProductWitnessSource,
    accepted: &RemoteQualificationAcceptanceEvidence,
) -> anyhow::Result<()> {
    if !(matches!(selected, ProductWitnessSource::Received { .. })
        && accepted.product_source.as_ref() == Some(selected))
    {
        return Err(selection_refused(
            "remote product testimony was accepted for a different product source",
        ));
    }
    Ok(())
}

/// A product testimony is usable for selection only when it carries the
/// consumer content it qualified, because that content is what the receiver
/// compares against its own preparation.
fn require_testimony_consumer_content(
    evidence: &ProductQualificationEvidence,
) -> anyhow::Result<&ryeos_state::external_content::products::qualification::ProductQualificationConsumerContentIdentity>
{
    evidence
        .consumer_content
        .as_ref()
        .context("remote product testimony carries no consumer content")
}

fn require_received_product_join(
    product: &VerifiedProductWitness,
    evidence: &ProductQualificationEvidence,
) -> anyhow::Result<()> {
    if product.attestation_hash != evidence.product_witness_hash
        || product.evidence.manifest_hash != evidence.result.subject_manifest_hash
        || ProductCaptureCoordinate::from_evidence(&product.evidence)?
            != evidence.product_coordinate
    {
        return Err(selection_refused(
            "remote qualification differs from its received product",
        ));
    }
    Ok(())
}

fn closure_limits(state: &AppState) -> anyhow::Result<ObjectClosureLimits> {
    state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()
}

/// Find this node's own acceptance of the received product that carries the
/// qualified witness, accepted from the same origin key for the same owner.
fn find_received_acceptance(
    state: &AppState,
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    limits: ObjectClosureLimits,
    owner_principal: &str,
    witness_hash: &str,
    origin_key: &lillux::crypto::VerifyingKey,
) -> anyhow::Result<String> {
    authority.ensure_guard(guard)?;
    let namespace = format!("admissions/{RECEIVED_PRODUCT_POLICY}");
    let heads = state
        .state_store
        .with_state_db(|db| db.list_generic_head_refs(&namespace))?;
    let cas = authority.cas_store()?;
    let byte_limit = limits
        .max_object_bytes
        .min(MAX_PRODUCT_ADMISSION_ATTESTATION_BYTES);
    let mut matching = Vec::new();
    for head in heads {
        if head.signer != state.identity.fingerprint() {
            continue;
        }
        // Another owner's, another origin's or an unrelated product's
        // acceptance is simply not a candidate; the exact candidate is fully
        // verified by the product load that follows.
        let Ok(value) = load_exact_cas_object_with_cas(&cas, &head.target_hash, byte_limit) else {
            continue;
        };
        let Ok(acceptance) = Attestation::from_value(&value) else {
            continue;
        };
        let Ok(received) = ReceivedProductEvidence::verify_attestation(
            &acceptance,
            state.identity.verifying_key(),
            owner_principal,
        ) else {
            continue;
        };
        if received.origin_verifying_key != origin_key.to_bytes() {
            continue;
        }
        let Ok(admission_value) =
            load_exact_cas_object_with_cas(&cas, &acceptance.subject_hash, byte_limit)
        else {
            continue;
        };
        let Ok(admission) = Attestation::from_value(&admission_value) else {
            continue;
        };
        if admission.subject_hash == witness_hash {
            matching.push(head.target_hash);
        }
    }
    ensure!(
        matching.len() <= 1,
        "the qualified product was received more than once from this origin by this operator"
    );
    matching
        .pop()
        .context("the qualified product was not received from this origin by this operator")
}

fn acceptance_byte_limit(limits: ObjectClosureLimits) -> u64 {
    limits.max_object_bytes.min(
        MAX_REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_BYTES as u64
            + MAX_PRODUCT_ADMISSION_ATTESTATION_BYTES,
    )
}

fn load_acceptance_attestation(
    authority: &PinnedStateAuthority,
    limits: ObjectClosureLimits,
    hash: &str,
) -> anyhow::Result<Attestation> {
    ensure!(
        lillux::valid_hash(hash),
        "remote qualification acceptance must be a canonical hash"
    );
    let value = load_exact_cas_object_with_cas(
        &authority.cas_store()?,
        hash,
        acceptance_byte_limit(limits),
    )?;
    Attestation::from_value(&value)
}

#[derive(Debug, Clone)]
struct LoadedAcceptance {
    hash: String,
    evidence: RemoteQualificationAcceptanceEvidence,
    verified: VerifiedRemoteQualificationTestimony,
}

/// Authenticate one acceptance attestation as this node's own signature and
/// re-verify the testimony it retains with its retained keys.
fn verify_acceptance_attestation(
    attestation: &Attestation,
    node_key: &lillux::crypto::VerifyingKey,
) -> anyhow::Result<LoadedAcceptance> {
    attestation.verify_with_key(node_key)?;
    ensure!(
        attestation.claim == REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM
            && attestation.policy == REMOTE_QUALIFICATION_ACCEPTANCE_POLICY,
        "attestation is not a remote qualification acceptance"
    );
    let evidence = RemoteQualificationAcceptanceEvidence::from_value(&attestation.evidence)?;
    let verified = evidence.verify()?;
    ensure!(
        attestation.subject_hash == verified.evidence.result().subject_manifest_hash
            && attestation.expires_at == evidence.testimony.expires_at,
        "remote qualification acceptance contradicts the testimony it retains"
    );
    Ok(LoadedAcceptance {
        hash: canonical_value_digest(&attestation.to_value())?,
        evidence,
        verified,
    })
}

fn load_acceptance_guarded(
    state: &AppState,
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    limits: ObjectClosureLimits,
    acceptance_hash: &str,
) -> anyhow::Result<LoadedAcceptance> {
    authority.ensure_guard(guard)?;
    let attestation = load_acceptance_attestation(authority, limits, acceptance_hash)?;
    let loaded = verify_acceptance_attestation(&attestation, state.identity.verifying_key())?;
    ensure!(
        loaded.hash == acceptance_hash,
        "remote qualification acceptance changed identity"
    );
    Ok(loaded)
}

/// Load the acceptance named by a binding, require it to be this node's
/// current published head for its coordinate, and load its received product
/// freshly when the lane has one.
fn read_published_acceptance(
    state: &AppState,
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    limits: ObjectClosureLimits,
    owner_principal: &str,
    acceptance_hash: &str,
) -> anyhow::Result<(LoadedAcceptance, Option<VerifiedProductWitness>)> {
    let loaded = load_acceptance_guarded(state, authority, guard, limits, acceptance_hash)?;
    let head = state
        .state_store
        .with_state_db(|db| {
            db.read_generic_head_ref(
                REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE,
                &loaded.verified.coordinate_id,
            )
        })?
        .context("remote qualification acceptance has no published head")?;
    ensure!(
        head.signer == state.identity.fingerprint() && head.target_hash == acceptance_hash,
        "remote qualification acceptance is not the exact published head"
    );
    let product = match &loaded.evidence.product_source {
        Some(source) => Some(load_product_source(
            state,
            authority,
            guard,
            limits,
            owner_principal,
            &loaded.verified.evidence.product()?.product_witness_hash,
            source,
            ProductSourceVerification::Fresh,
        )?),
        None => None,
    };
    Ok((loaded, product))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_config::sections::external_execution::ExternalRuntimeContentQualificationBinding;
    use ryeos_state::Signer;
    use ryeos_state::external_content::products::qualification_testimony::{
        REMOTE_QUALIFICATION_TESTIMONY_CLAIM, REMOTE_QUALIFICATION_TESTIMONY_POLICY,
    };
    use std::sync::Arc;

    struct KeySigner(lillux::crypto::SigningKey, String);

    impl KeySigner {
        fn new(seed: u8) -> Self {
            let key = lillux::crypto::SigningKey::from_bytes(&[seed; 32]);
            let fingerprint = lillux::crypto::fingerprint(&key.verifying_key());
            Self(key, fingerprint)
        }
    }

    impl Signer for KeySigner {
        fn sign(&self, bytes: &[u8]) -> Vec<u8> {
            use lillux::crypto::Signer as _;
            self.0.sign(bytes).to_bytes().to_vec()
        }
        fn fingerprint(&self) -> &str {
            &self.1
        }
        fn verifying_key(&self) -> lillux::crypto::VerifyingKey {
            self.0.verifying_key()
        }
    }

    const ACCEPTANCE_REF: &str = "config:fixtures/acceptance";

    struct Fixture {
        attester: KeySigner,
        origin_node: KeySigner,
        receiver: KeySigner,
        testimony: Attestation,
        evidence: RemoteQualificationAcceptanceEvidence,
    }

    fn fixture() -> Fixture {
        fixture_at("origin-site")
    }

    /// The fixture testimony from the origin site `site`.
    fn fixture_at(site: &str) -> Fixture {
        let attester = KeySigner::new(7);
        let origin_node = KeySigner::new(9);
        let receiver = KeySigner::new(11);
        let selections = ryeos_state::external_content::products::qualification::test_support::qualified_runtime_selections(
            &"4".repeat(64),
        )
        .unwrap();
        let mut evidence = selections
            .get("auxiliary")
            .unwrap()
            .qualification
            .clone()
            .unwrap()
            .evidence;
        evidence.product_coordinate.owner_principal = format!("fp:{}", attester.fingerprint());
        evidence.verifier.result_digest = evidence.result.digest().unwrap();
        evidence.validate().unwrap();
        let qualification = evidence
            .sign_attestation(
                &origin_node,
                "2026-10-20T00:00:00Z".into(),
                Some("2026-10-30T00:00:00Z".into()),
            )
            .unwrap();
        let body = RemoteQualificationTestimonyBody::new_product(
            qualification,
            site.into(),
            ACCEPTANCE_REF.into(),
        )
        .unwrap();
        let testimony = body
            .sign(
                &attester,
                &origin_node.verifying_key(),
                "2026-10-21T00:00:00Z".into(),
                "2026-10-25T00:00:00Z".into(),
            )
            .unwrap();
        let acceptance_evidence = RemoteQualificationAcceptanceEvidence {
            schema: REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_SCHEMA.into(),
            lane: QualificationLane::Product,
            testimony: testimony.clone(),
            product_source: Some(ProductWitnessSource::Received {
                acceptance_hash: "a".repeat(64),
            }),
            acceptance_policy_ref: ACCEPTANCE_REF.into(),
            acceptance_policy_digest: "b".repeat(64),
            attester_verifying_key: attester.verifying_key().to_bytes(),
            origin_node_verifying_key: origin_node.verifying_key().to_bytes(),
            accepted_claims: body.asserted_claims.clone(),
            rederived: QualificationLane::Product.rederived(),
            asserted: QualificationLane::Product.asserted(),
            issuer: RemoteQualificationAcceptanceIssuer::Operator {
                principal: format!("fp:{}", attester.fingerprint()),
            },
        };
        Fixture {
            attester,
            origin_node,
            receiver,
            testimony,
            evidence: acceptance_evidence,
        }
    }

    fn acceptance(f: &Fixture) -> Attestation {
        Attestation::unsigned(
            f.testimony.subject_hash.clone(),
            REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM.into(),
            REMOTE_QUALIFICATION_ACCEPTANCE_POLICY.into(),
            "2026-10-22T00:00:00Z".into(),
            f.testimony.expires_at.clone(),
            serde_json::to_value(&f.evidence).unwrap(),
        )
        .sign(&f.receiver)
        .unwrap()
    }

    #[test]
    fn acceptance_attestation_round_trips_under_the_receiver_key_only() {
        let f = fixture();
        let attestation = acceptance(&f);
        let loaded =
            verify_acceptance_attestation(&attestation, &f.receiver.verifying_key()).unwrap();
        assert_eq!(loaded.verified.testimony, f.testimony);
        assert_eq!(
            loaded.hash,
            canonical_value_digest(&attestation.to_value()).unwrap()
        );
        assert!(
            verify_acceptance_attestation(&attestation, &f.origin_node.verifying_key()).is_err()
        );
        assert!(verify_acceptance_attestation(&attestation, &f.attester.verifying_key()).is_err());
    }

    #[test]
    fn acceptance_attestation_refuses_contradicting_envelopes() {
        let f = fixture();
        let sign = |subject: String, claim: &str, policy: &str, expires: Option<String>| {
            Attestation::unsigned(
                subject,
                claim.into(),
                policy.into(),
                "2026-10-22T00:00:00Z".into(),
                expires,
                serde_json::to_value(&f.evidence).unwrap(),
            )
            .sign(&f.receiver)
            .unwrap()
        };
        let key = f.receiver.verifying_key();
        let good_subject = f.testimony.subject_hash.clone();
        let good_expiry = f.testimony.expires_at.clone();
        assert!(
            verify_acceptance_attestation(
                &sign(
                    good_subject.clone(),
                    REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM,
                    REMOTE_QUALIFICATION_ACCEPTANCE_POLICY,
                    good_expiry.clone()
                ),
                &key
            )
            .is_ok()
        );
        // A testimony envelope is never an acceptance, and an acceptance with
        // a longer life or another subject contradicts its retained testimony.
        assert!(
            verify_acceptance_attestation(
                &sign(
                    good_subject.clone(),
                    REMOTE_QUALIFICATION_TESTIMONY_CLAIM,
                    REMOTE_QUALIFICATION_TESTIMONY_POLICY,
                    good_expiry.clone()
                ),
                &key
            )
            .is_err()
        );
        assert!(
            verify_acceptance_attestation(
                &sign(
                    good_subject.clone(),
                    REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM,
                    REMOTE_QUALIFICATION_ACCEPTANCE_POLICY,
                    Some("2026-10-31T00:00:00Z".into())
                ),
                &key
            )
            .is_err()
        );
        assert!(
            verify_acceptance_attestation(
                &sign(
                    "0".repeat(64),
                    REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM,
                    REMOTE_QUALIFICATION_ACCEPTANCE_POLICY,
                    good_expiry
                ),
                &key
            )
            .is_err()
        );
    }

    #[test]
    fn a_remote_acceptance_is_never_a_local_qualification_witness() {
        let f = fixture();
        let attestation = acceptance(&f);
        let root = tempfile::tempdir().unwrap();
        let (_owner, mut state) = crate::state::test_support::build(root.path()).unwrap();
        state.node_policy = Arc::new(
            ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                Arc::new(NodeObjectClosurePolicy {
                    schema: 1,
                    max_roots: 256,
                    max_objects: 32_768,
                    max_blobs: 32_768,
                    max_object_bytes: 32 * 1024 * 1024,
                    max_total_object_bytes: 64 * 1024 * 1024,
                    max_blob_bytes: 128 * 1024 * 1024,
                    max_total_blob_bytes: 128 * 1024 * 1024,
                    max_response_bytes: 256 * 1024 * 1024,
                    max_links_per_object: 100_000,
                    local_verification: None,
                }),
                Arc::new(
                    ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(),
                ),
            ]),
        );
        let authority = state.state_store.pinned_state_authority().unwrap();
        let limits = closure_limits(&state).unwrap();
        let stored = authority
            .cas_store()
            .unwrap()
            .put_object(&attestation.to_value())
            .unwrap();
        let acceptance_hash = stored.hash;
        let owner = format!("fp:{}", f.attester.fingerprint());
        let error = with_state_guard(&authority, |guard| {
            load_current_qualification(&state, &authority, guard, limits, &owner, &acceptance_hash)
        })
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        // The same hash is not an acceptance until the receiver's own key
        // signed it and its head exists.
        let wrong_node = KeySigner::new(13);
        assert!(verify_acceptance_attestation(&attestation, &wrong_node.verifying_key()).is_err());
    }

    #[test]
    fn acceptance_refuses_an_attester_without_a_current_grant() {
        let f = fixture();
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = crate::state::test_support::build(root.path()).unwrap();
        let owner = format!("fp:{}", f.attester.fingerprint());
        let error = accept_testimony_for_owner(
            &state,
            &owner,
            &f.origin_node.verifying_key(),
            f.testimony.clone(),
            "2026-10-22T00:00:00Z",
        )
        .unwrap_err();
        assert!(error.to_string().contains("grant was revoked"));
        // The authenticated submitter must be the issuer.
        let stranger = format!("fp:{}", "1".repeat(64));
        let error = accept_testimony_for_owner(
            &state,
            &stranger,
            &f.origin_node.verifying_key(),
            f.testimony,
            "2026-10-22T00:00:00Z",
        )
        .unwrap_err();
        assert!(error.to_string().contains("authenticated operator"));
    }

    #[test]
    fn content_launch_check_refuses_without_a_binding_selection_or_grant() {
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = crate::state::test_support::build(root.path()).unwrap();
        let owner = format!("fp:{}", "9".repeat(64));
        let context = HandlerContext::new(owner.clone(), vec![], true);
        let mut binding = ExternalRuntimeContentQualificationBinding {
            activation_ref: "config:fixtures/activation".into(),
            coordinate_id: "1".repeat(64),
            attestation_hash: "2".repeat(64),
            owner_principal: owner,
            required_claims: vec!["runtime_compatible".into()],
            remote_testimony: None,
        };
        let error = verify_current_remote_runtime_content_testimony(
            &state,
            &context,
            &binding,
            &"4".repeat(64),
        )
        .unwrap_err();
        assert!(error.to_string().contains("no remote testimony"));
        binding.remote_testimony = Some(
            crate::node_config::sections::external_execution::ExternalRemoteQualificationTestimonyBinding {
                acceptance_hash: "3".repeat(64),
                acceptance_policy_ref: ACCEPTANCE_REF.into(),
            },
        );
        let error = verify_current_remote_runtime_content_testimony(
            &state,
            &context,
            &binding,
            &"4".repeat(64),
        )
        .unwrap_err();
        assert!(error.to_string().contains("grant was revoked"));
    }

    #[test]
    fn a_testimony_expires_with_the_qualification_or_the_maximum_age() {
        let fixture = fixture();
        let mut unbounded = fixture.testimony.clone();
        unbounded.expires_at = None;
        let expiry = testimony_expiry(&unbounded, "2026-10-21T00:00:00Z").unwrap();
        assert_eq!(expiry, "2026-11-21T00:00:00Z");
        let mut sooner = fixture.testimony;
        sooner.expires_at = Some("2026-10-25T00:00:00Z".into());
        let expiry = testimony_expiry(&sooner, "2026-10-21T00:00:00Z").unwrap();
        assert_eq!(expiry, "2026-10-25T00:00:00Z");
    }

    #[test]
    fn launch_check_refuses_without_a_binding_selection_or_grant() {
        let f = fixture();
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = crate::state::test_support::build(root.path()).unwrap();
        let mut binding = ExternalRuntimeQualificationBinding {
            attestation_hash: "1".repeat(64),
            owner_principal: format!("fp:{}", f.attester.fingerprint()),
            qualification: ProductRelationshipQualification {
                policy_ref: Some("config:fixtures/qualification".into()),
                required_claims: vec!["snapshot_v1".into()],
            },
            remote_testimony: None,
        };
        let error =
            verify_current_remote_runtime_testimony(&state, &binding, &"4".repeat(64)).unwrap_err();
        assert!(error.to_string().contains("no remote testimony"));
        binding.remote_testimony = Some(
            crate::node_config::sections::external_execution::ExternalRemoteQualificationTestimonyBinding {
                acceptance_hash: "2".repeat(64),
                acceptance_policy_ref: ACCEPTANCE_REF.into(),
            },
        );
        let error =
            verify_current_remote_runtime_testimony(&state, &binding, &"4".repeat(64)).unwrap_err();
        assert!(error.to_string().contains("grant was revoked"));
    }
    fn selection_fixture_product(owner: &str) -> VerifiedProductWitness {
        use ryeos_state::external_content::products::*;
        let declaration = ProductDeclaration {
            name: "runtime".into(),
            source: ProductSource::RetainedProject {},
            path: "products/runtime".into(),
            shape: ProductShape::Tree,
            storage: ProductStorage::Content,
            required: true,
            bounds: ProductBounds {
                maximum_entries: 4,
                maximum_depth: 2,
                maximum_file_bytes: 1024,
                maximum_total_bytes: 1024,
            },
            expected_manifest_hash: None,
        };
        let declarations = ProductDeclarations {
            schema: PRODUCT_DECLARATIONS_SCHEMA.into(),
            output_roots: vec![],
            products: vec![declaration.clone()],
        };
        let producer = ProductProducerAdmission {
            canonical_ref: "graph:fixtures/build".into(),
            effective_definition_digest: "1".repeat(64),
            exact_program_hash: "2".repeat(64),
            producer_project_snapshot_hash: "3".repeat(64),
            launch_authority_digest: "4".repeat(64),
            admitted_parameters_digest: canonical_value_digest(&serde_json::json!({})).unwrap(),
        };
        let evidence = ProductCaptureEvidence {
            schema: PRODUCT_CAPTURE_EVIDENCE_SCHEMA,
            owner_principal: owner.to_owned(),
            chain_root_id: "T-fixture-root".into(),
            thread_id: "T-fixture-terminal".into(),
            admitted_launch_capsule_hash: "5".repeat(64),
            root_producer: producer.clone(),
            producer,
            result_project_snapshot_hash: "6".repeat(64),
            workspace_output_capture_hash: None,
            producer_partition_identity: None,
            recipe_binding: "product_recipe".into(),
            recipe_purpose: ProductRecipePurpose::GeneralProductV1,
            recipe_ref: "config:fixtures/products".into(),
            recipe_raw_content_digest: "7".repeat(64),
            declarations_hash: declarations.content_hash().unwrap(),
            declarations,
            relationships:
                ryeos_state::external_content::products::composition::ProductRelationships::empty(),
            declaration,
            capture_policy_digest: "8".repeat(64),
            manifest_hash: "9".repeat(64),
            manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
            entry_count: 1,
            total_bytes: 1,
        };
        let signer = KeySigner::new(11);
        let attestation = evidence
            .sign_attestation(&signer, "2026-10-20T00:00:00Z".into())
            .unwrap();
        VerifiedProductWitness {
            coordinate_id: "c".repeat(64),
            attestation_hash: canonical_value_digest(&attestation.to_value()).unwrap(),
            attestation,
            evidence,
        }
    }

    fn selection_fixture_relationship(policy_ref: Option<&str>) -> ProductRelationship {
        use ryeos_state::external_content::products::composition::{
            ProductRelationshipConsumer, ProductRelationshipProducer,
            ProductRelationshipRequiredProduct,
        };
        use ryeos_state::external_content::products::{
            ProductBounds, ProductShape, ProductStorage,
        };
        ProductRelationship {
            name: "runtime_to_worker".into(),
            producer: ProductRelationshipProducer {
                canonical_ref: "graph:fixtures/build".into(),
                recipe_binding: "product_recipe".into(),
                product_name: "runtime".into(),
                parameters: serde_json::json!({}),
            },
            consumer: ProductRelationshipConsumer {
                canonical_ref: "config:fixtures/worker".into(),
                declaration_id: "runtime".into(),
            },
            required_product: ProductRelationshipRequiredProduct {
                shape: ProductShape::Tree,
                storage: ProductStorage::Content,
                bounds: ProductBounds {
                    maximum_entries: 4,
                    maximum_depth: 2,
                    maximum_file_bytes: 1024,
                    maximum_total_bytes: 1024,
                },
            },
            qualification: ProductRelationshipQualification {
                policy_ref: policy_ref.map(str::to_owned),
                required_claims: vec!["snapshot_v1".into()],
            },
        }
    }

    #[test]
    fn selection_check_refuses_without_a_testimony_a_policy_the_attester_or_a_grant() {
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = crate::state::test_support::build(root.path()).unwrap();
        let authority = state.state_store.pinned_state_authority().unwrap();
        // The fixture node has no compiled closure policy; the refusals under
        // test fire before any closure traversal needs real bounds.
        let limits = ryeos_state::object_closure::ObjectClosureLimits::default();
        let owner = format!("fp:{}", "9".repeat(64));
        let context = HandlerContext::new(owner.clone(), vec![], true);
        let product = selection_fixture_product(&owner);
        let acceptance_hash = "3".repeat(64);
        let mut selector = ProductSelection {
            declaration_id: "runtime".into(),
            witness_hash: product.attestation_hash.clone(),
            witness_source: ProductWitnessSource::Received {
                acceptance_hash: acceptance_hash.clone(),
            },
            qualification_hash: Some("2".repeat(64)),
            remote_testimony: None,
        };
        let relationship = selection_fixture_relationship(Some("config:fixtures/qualification"));
        let check = |context: &HandlerContext,
                     selector: &ProductSelection,
                     relationship: &ProductRelationship| {
            verify_current_remote_selection_testimony(
                &state,
                context,
                &authority,
                limits,
                selector,
                relationship,
                &product,
            )
            .unwrap_err()
            .to_string()
        };
        assert!(check(&context, &selector, &relationship).contains("names no remote testimony"));
        selector.remote_testimony = Some(
            ryeos_state::external_content::products::composition::ProductSelectionRemoteTestimony {
                acceptance_hash,
                acceptance_policy_ref: ACCEPTANCE_REF.into(),
            },
        );
        let unqualified = selection_fixture_relationship(None);
        assert!(
            check(&context, &selector, &unqualified)
                .contains("requires a signed qualification policy")
        );
        let stranger = HandlerContext::new(format!("fp:{}", "1".repeat(64)), vec![], true);
        assert!(
            check(&stranger, &selector, &relationship)
                .contains("attester is not the selecting operator")
        );
        // Without a current node-signed grant for the selecting operator,
        // nothing about the testimony is consulted.
        assert!(check(&context, &selector, &relationship).contains("grant was revoked"));
    }

    #[test]
    fn selection_disagreement_is_a_typed_refusal_that_keeps_its_message() {
        let f = fixture();
        let other = ProductWitnessSource::Received {
            acceptance_hash: "b".repeat(64),
        };
        let error = require_selected_source_is_accepted(&other, &f.evidence).unwrap_err();
        let typed = SelectedQualificationRefused::find(&error).expect("typed refusal");
        assert_eq!(typed.code(), "selected_qualification_refused");
        assert!(error.to_string().contains("different product source"));
        let wrapped = error.context("admit selection");
        assert!(SelectedQualificationRefused::find(&wrapped).is_some());
        assert!(SelectedQualificationRefused::find(&anyhow::anyhow!("other")).is_none());
    }

    #[test]
    fn selection_requires_the_accepted_product_source_and_the_consumer_content() {
        let f = fixture();
        let accepted = ProductWitnessSource::Received {
            acceptance_hash: "a".repeat(64),
        };
        require_selected_source_is_accepted(&accepted, &f.evidence).unwrap();
        for other in [
            ProductWitnessSource::Received {
                acceptance_hash: "b".repeat(64),
            },
            ProductWitnessSource::LocalCapture {},
        ] {
            assert!(
                require_selected_source_is_accepted(&other, &f.evidence)
                    .unwrap_err()
                    .to_string()
                    .contains("different product source")
            );
        }
        let mut local_only = f.evidence.clone();
        local_only.product_source = None;
        assert!(require_selected_source_is_accepted(&accepted, &local_only).is_err());
        // The fixture qualification was produced without a consumer context.
        let verified = f.evidence.verify().unwrap();
        let error =
            require_testimony_consumer_content(verified.evidence.product().unwrap()).unwrap_err();
        assert!(error.to_string().contains("no consumer content"));
    }

    /// The fixture testimony from the origin site its origin node key names,
    /// and the one runtime_products entry that names it exactly.
    fn profile_fixture() -> (Fixture, RuntimeProductEntry) {
        let origin_site =
            ryeos_node_runtime::identity::site_id_for_key(&KeySigner::new(9).verifying_key());
        let f = fixture_at(&origin_site);
        let verified = f.evidence.verify().unwrap();
        let evidence = verified.evidence.product().unwrap();
        let entry = RuntimeProductEntry {
            runtime_item_ref: "tool:fixtures/runtimes/python".into(),
            slot_id: "runtime".into(),
            attester: ryeos_state::external_content::products::qualification_testimony::RemoteQualificationTrustedAttester {
                principal: format!("fp:{}", f.attester.fingerprint()),
                origin_site_id: origin_site,
            },
            attester_verifying_key: f.attester.verifying_key().to_bytes(),
            origin_node_verifying_key: f.origin_node.verifying_key().to_bytes(),
            product: ryeos_node_runtime::node_policy::sections::runtime_products::RuntimeProductIdentity {
                witness_hash: evidence.product_witness_hash.clone(),
                qualification_hash: verified.body.qualification_attestation_hash.clone(),
                relationship: "runtime_to_worker".into(),
            },
            acceptance_policy_ref: ACCEPTANCE_REF.into(),
            acceptance_policy_digest: "d".repeat(64),
            qualification_policy_ref: evidence.policy_source.canonical_ref.clone(),
            qualification_policy_digest: qualification_policy_digest(&evidence.policy_source)
                .unwrap(),
        };
        profile_policy(vec![entry.clone()]).validate().unwrap();
        (f, entry)
    }

    fn profile_policy(entries: Vec<RuntimeProductEntry>) -> RuntimeProductsPolicy {
        RuntimeProductsPolicy {
            schema: 1,
            entries,
            host_interpreters: Vec::new(),
        }
    }

    /// Apply a node policy generation whose runtime_products names `entries`.
    fn apply_profile(state: &mut AppState, entries: Vec<RuntimeProductEntry>) {
        state.node_policy = Arc::new(
            ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![Arc::new(
                profile_policy(entries),
            )]),
        );
    }

    #[test]
    fn a_policy_listing_attesters_must_list_exactly_the_entrys_attester() {
        use ryeos_state::external_content::products::qualification_testimony::{
            RemoteQualificationAcceptancePolicy, RemoteQualificationTrustedAttester,
        };
        let (_f, entry) = profile_fixture();
        let mut policy = RemoteQualificationAcceptancePolicy {
            schema: ryeos_state::external_content::products::qualification_testimony::REMOTE_QUALIFICATION_ACCEPTANCE_POLICY_SCHEMA.into(),
            qualification_policy_ref: entry.qualification_policy_ref.clone(),
            trusted_attesters: Vec::new(),
            required_claims: Vec::new(),
            allowed_claims: Vec::new(),
            accepted_verifier_definition_digests: Vec::new(),
            accepted_verifier_artifact_digests: Vec::new(),
            accepted_origin_holdings: Vec::new(),
            allowed_lanes: Vec::new(),
            max_testimony_age_seconds: 1,
            max_clock_skew_seconds: 0,
        };
        // A policy that carries no attester leaves the entry as the only pin.
        require_policy_attesters_equal_entry(&policy, &entry).unwrap();
        policy.trusted_attesters = vec![entry.attester.clone()];
        require_policy_attesters_equal_entry(&policy, &entry).unwrap();
        let other = RemoteQualificationTrustedAttester {
            principal: format!("fp:{}", "0".repeat(64)),
            origin_site_id: entry.attester.origin_site_id.clone(),
        };
        for differing in [
            vec![other.clone()],
            vec![entry.attester.clone(), other.clone()],
            vec![RemoteQualificationTrustedAttester {
                principal: entry.attester.principal.clone(),
                origin_site_id: "elsewhere".into(),
            }],
        ] {
            policy.trusted_attesters = differing;
            let error = require_policy_attesters_equal_entry(&policy, &entry).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("differ from the node runtime_products entry's attester"),
                "{error}"
            );
        }
    }

    #[test]
    fn an_exact_profile_entry_is_found_and_accepts_under_its_generation() {
        let (f, entry) = profile_fixture();
        let policy = profile_policy(vec![entry.clone()]);
        let found = profile_entry_for_testimony(&policy, &f.testimony)
            .unwrap()
            .expect("the entry names the testimony exactly");
        assert_eq!(found, &entry);
        // The entry's keys are the only keys the testimony is verified with.
        let verified = verify_remote_qualification_testimony(
            &f.testimony,
            &found.attester_key().unwrap(),
            &found.origin_node_key().unwrap(),
        )
        .unwrap();
        require_profile_entry_match(found, &verified).unwrap();
        require_unrevoked_profile_keys(&ryeos_engine::trust::TrustStore::empty(), found).unwrap();
        require_pinned_policy_digest(
            "remote qualification policy",
            &qualification_policy_digest(verified.evidence.policy_source()).unwrap(),
            &found.qualification_policy_digest,
        )
        .unwrap();
        // The acceptance it records names the generation and the entry's keys.
        let mut evidence = f.evidence.clone();
        evidence.attester_verifying_key = found.attester_verifying_key;
        evidence.origin_node_verifying_key = found.origin_node_verifying_key;
        evidence.issuer = RemoteQualificationAcceptanceIssuer::ProfileGeneration {
            generation_digest: "f".repeat(64),
            attester_principal: found.attester.principal.clone(),
        };
        let attestation = Attestation::unsigned(
            f.testimony.subject_hash.clone(),
            REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM.into(),
            REMOTE_QUALIFICATION_ACCEPTANCE_POLICY.into(),
            "2026-10-22T00:00:00Z".into(),
            f.testimony.expires_at.clone(),
            serde_json::to_value(&evidence).unwrap(),
        )
        .sign(&f.receiver)
        .unwrap();
        let loaded =
            verify_acceptance_attestation(&attestation, &f.receiver.verifying_key()).unwrap();
        assert_eq!(loaded.evidence.issuer.kind(), "profile_generation");
        assert_eq!(loaded.verified.testimony, f.testimony);
    }

    #[test]
    fn a_profile_acceptance_lapses_when_the_applied_entry_is_dropped_or_changed() {
        let (f, entry) = profile_fixture();
        let mut evidence = f.evidence.clone();
        evidence.attester_verifying_key = entry.attester_verifying_key;
        evidence.origin_node_verifying_key = entry.origin_node_verifying_key;
        evidence.acceptance_policy_digest = entry.acceptance_policy_digest.clone();
        evidence.issuer = RemoteQualificationAcceptanceIssuer::ProfileGeneration {
            generation_digest: "f".repeat(64),
            attester_principal: entry.attester.principal.clone(),
        };
        // The generation still names the exact entry: current.
        assert!(
            profile_acceptance_is_current(&profile_policy(vec![entry.clone()]), &evidence).unwrap()
        );
        // A later generation that dropped the entry: lapsed.
        assert!(!profile_acceptance_is_current(&profile_policy(Vec::new()), &evidence).unwrap());
        // One changed field of the entry: lapsed.
        let mutations: Vec<Box<dyn Fn(&mut RuntimeProductEntry)>> = vec![
            Box::new(|entry| entry.product.qualification_hash = "1".repeat(64)),
            Box::new(|entry| entry.product.witness_hash = "2".repeat(64)),
            Box::new(|entry| entry.attester.origin_site_id = "site:other".into()),
            Box::new(|entry| entry.attester_verifying_key = [3u8; 32]),
            Box::new(|entry| entry.origin_node_verifying_key = [4u8; 32]),
            Box::new(|entry| entry.acceptance_policy_digest = "e".repeat(64)),
            Box::new(|entry| entry.qualification_policy_digest = "e".repeat(64)),
            Box::new(|entry| entry.acceptance_policy_ref = "config:fixtures/other".into()),
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut changed = entry.clone();
            mutate(&mut changed);
            assert!(
                !profile_acceptance_is_current(&profile_policy(vec![changed]), &evidence).unwrap(),
                "mutation {index}"
            );
        }

        // Doctor's classification states the lapse with its generation.
        use crate::operator_external_content::remote_testimony_inspection::{
            ProfileAcceptanceRecord, RemoteContentTestimonyReport,
        };
        let report = RemoteContentTestimonyReport {
            profile_acceptances: vec![ProfileAcceptanceRecord {
                coordinate_id: "1".repeat(64),
                acceptance_hash: "2".repeat(64),
                evidence,
            }],
            ..Default::default()
        };
        let current = report
            .profile_acceptance_standings(&profile_policy(vec![entry]))
            .unwrap();
        assert!(current[0].current && current[0].statement == "current");
        let lapsed = report
            .profile_acceptance_standings(&profile_policy(Vec::new()))
            .unwrap();
        assert!(!lapsed[0].current);
        assert_eq!(lapsed[0].accepted_generation, "f".repeat(64));
        assert_eq!(
            lapsed[0].statement,
            format!(
                "lapsed (accepted under generation {}; the applied generation no longer names it)",
                "f".repeat(64)
            )
        );
    }

    #[test]
    fn one_differing_field_is_no_profile_entry() {
        let (f, entry) = profile_fixture();
        let other_principal = format!("fp:{}", KeySigner::new(8).fingerprint());
        let mutations: Vec<Box<dyn Fn(&mut RuntimeProductEntry)>> = vec![
            Box::new(|entry: &mut RuntimeProductEntry| {
                entry.product.qualification_hash = "1".repeat(64)
            }),
            Box::new(|entry: &mut RuntimeProductEntry| entry.product.witness_hash = "2".repeat(64)),
            Box::new(|entry: &mut RuntimeProductEntry| {
                entry.acceptance_policy_ref = "config:fixtures/other".into()
            }),
            Box::new(|entry: &mut RuntimeProductEntry| {
                entry.qualification_policy_ref = "config:fixtures/other".into()
            }),
            Box::new(|entry: &mut RuntimeProductEntry| {
                entry.attester.origin_site_id = "site:other".into()
            }),
            Box::new(move |entry: &mut RuntimeProductEntry| {
                entry.attester.principal = other_principal.clone()
            }),
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut differing = entry.clone();
            mutate(&mut differing);
            let policy = profile_policy(vec![differing]);
            assert!(
                profile_entry_for_testimony(&policy, &f.testimony)
                    .unwrap()
                    .is_none(),
                "mutation {index}"
            );
        }
        assert!(
            profile_entry_for_testimony(&profile_policy(Vec::new()), &f.testimony)
                .unwrap()
                .is_none()
        );

        // Through the acceptance itself: nothing is read or refused, so the
        // caller may fall back to the operator path.
        let mut differing = entry;
        differing.product.qualification_hash = "1".repeat(64);
        let root = tempfile::tempdir().unwrap();
        let (_owner, mut state) = crate::state::test_support::build(root.path()).unwrap();
        apply_profile(&mut state, vec![differing]);
        let outcome = accept_testimony_under_profile(
            &state,
            f.testimony,
            "fp:deliverer",
            "2026-10-22T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(
            outcome,
            ProfileTestimonyAcceptance::NoProfileEntry
        ));
    }

    #[test]
    fn a_policy_without_an_entry_accepts_nothing_on_the_profiles_word() {
        let (f, _entry) = profile_fixture();
        // No entry at all, and a policy that states only a host interpreter
        // line: neither names the well-formed testimony.
        for policy in [
            profile_policy(Vec::new()),
            RuntimeProductsPolicy {
                schema: 1,
                entries: Vec::new(),
                host_interpreters: vec![
                    ryeos_node_runtime::node_policy::sections::runtime_products::HostInterpreterLine {
                        runtime_item_ref: "tool:fixtures/runtimes/python".into(),
                        slot_id: "runtime".into(),
                    },
                ],
            },
        ] {
            let root = tempfile::tempdir().unwrap();
            let (_owner, mut state) = crate::state::test_support::build(root.path()).unwrap();
            state.node_policy = Arc::new(
                ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                    Arc::new(policy),
                ]),
            );
            let outcome =
                accept_testimony_under_profile(&state, f.testimony.clone(), "fp:deliverer", NOW)
                    .unwrap();
            assert!(matches!(
                outcome,
                ProfileTestimonyAcceptance::NoProfileEntry
            ));
        }
    }

    #[test]
    fn an_entry_naming_an_absent_acceptance_policy_is_refused_at_resolution() {
        let (f, entry) = profile_fixture();
        // The fixture's acceptance ref names no config in the node's bundles.
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = profile_state(root.path(), vec![entry.clone()]);
        let verified = verify_remote_qualification_testimony(
            &f.testimony,
            &entry.attester_key().unwrap(),
            &entry.origin_node_key().unwrap(),
        )
        .unwrap();
        let resolved = resolve_admitting_policies(
            &state,
            &verified,
            Some(PinnedPolicyDigests {
                acceptance: &entry.acceptance_policy_digest,
                qualification: &entry.qualification_policy_digest,
            }),
        );
        assert!(
            resolved.is_err(),
            "an acceptance policy that does not exist must not resolve"
        );
        // Through the acceptance itself the same refusal arrives as an error,
        // and nothing is accepted.
        let outcome =
            accept_testimony_under_profile(&state, f.testimony.clone(), "fp:deliverer", NOW);
        assert!(outcome.is_err(), "nothing is accepted on a missing policy");
    }

    #[test]
    fn a_revoked_attester_or_origin_node_key_refuses() {
        use ryeos_engine::trust::{
            SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore,
        };
        let (_f, entry) = profile_fixture();
        let node = KeySigner::new(11).verifying_key();
        let record = |key: &lillux::crypto::VerifyingKey, status| {
            SignerRecord::new(
                key,
                "profile-test",
                SignerRole::ProjectAuthor,
                SignerScope::authoring_default(),
                status,
            )
        };
        let attester = entry.attester_key().unwrap();
        let origin_node = entry.origin_node_key().unwrap();
        let active =
            TrustStore::from_registry(node, vec![record(&attester, SignerStatus::Active)]).unwrap();
        require_unrevoked_profile_keys(&active, &entry).unwrap();
        let revoked_attester =
            TrustStore::from_registry(node, vec![record(&attester, SignerStatus::Revoked)])
                .unwrap();
        let error = require_unrevoked_profile_keys(&revoked_attester, &entry).unwrap_err();
        assert!(error.to_string().contains("attester key"), "{error}");
        let revoked_origin =
            TrustStore::from_registry(node, vec![record(&origin_node, SignerStatus::Revoked)])
                .unwrap();
        let error = require_unrevoked_profile_keys(&revoked_origin, &entry).unwrap_err();
        assert!(error.to_string().contains("origin node key"), "{error}");
    }

    #[test]
    fn a_release_tombstone_refuses_the_profile_path() {
        let (f, entry) = profile_fixture();
        let root = tempfile::tempdir().unwrap();
        let (_owner, mut state) = crate::state::test_support::build(root.path()).unwrap();
        apply_profile(&mut state, vec![entry.clone()]);
        let coordinate = f.evidence.verify().unwrap().coordinate_id;
        let key = RemoteQualificationAcceptanceTombstone::key(
            &coordinate,
            &entry.attester.principal,
            &entry.attester.origin_site_id,
        )
        .unwrap();
        require_no_release_tombstone(&state, &key).unwrap();
        {
            let authority = state.state_store.pinned_state_authority().unwrap();
            let guard = authority.acquire_shared_guard().unwrap();
            let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
            state
                .state_store
                .with_state_db(|db| {
                    db.write_generic_head_ref(
                        REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_HEAD_NAMESPACE,
                        &key,
                        &"a".repeat(64),
                        &signer,
                        &guard,
                    )
                })
                .unwrap();
        }
        let error = accept_testimony_under_profile(
            &state,
            f.testimony,
            "fp:deliverer",
            "2026-10-22T00:00:00Z",
        )
        .unwrap_err();
        assert!(error.to_string().contains("released"), "{error:#}");
    }

    #[test]
    fn releasing_an_acceptance_writes_once_and_then_refuses_the_profile_path() {
        let (f, entry) = profile_fixture();
        let root = tempfile::tempdir().unwrap();
        let (_owner, mut state) = crate::state::test_support::build(root.path()).unwrap();
        apply_profile(&mut state, vec![entry.clone()]);
        let coordinate = f.evidence.verify().unwrap().coordinate_id;
        let operator = format!("fp:{}", f.attester.fingerprint());
        let release = |now: &str| {
            release_acceptance(
                &state,
                &operator,
                &coordinate,
                &entry.attester.principal,
                &entry.attester.origin_site_id,
                now,
            )
            .unwrap()
        };
        let first = release("2026-10-22T00:00:00Z");
        assert!(!first.reused_existing);
        assert_eq!(first.tombstone.released_by, operator);
        require_no_release_tombstone(&state, &first.key).unwrap_err();
        let second = release("2026-10-23T00:00:00Z");
        assert!(second.reused_existing);
        assert_eq!(second.tombstone, first.tombstone);
        assert_eq!(second.key, first.key);
        let error = accept_testimony_under_profile(
            &state,
            f.testimony,
            "fp:deliverer",
            "2026-10-22T00:00:00Z",
        )
        .unwrap_err();
        assert!(error.to_string().contains("released"), "{error:#}");
    }

    #[test]
    fn a_policy_digest_other_than_the_pinned_one_refuses() {
        let (f, entry) = profile_fixture();
        let verified = f.evidence.verify().unwrap();
        let resolved = qualification_policy_digest(verified.evidence.policy_source()).unwrap();
        require_pinned_policy_digest("remote qualification policy", &resolved, &resolved).unwrap();
        let error = require_pinned_policy_digest(
            "remote qualification acceptance policy",
            &resolved,
            &entry.acceptance_policy_digest,
        )
        .unwrap_err();
        assert!(error.to_string().contains("pins"), "{error}");
        let mut edited = verified.evidence.policy_source().clone();
        edited.raw_content_digest = "0".repeat(64);
        let error = require_pinned_policy_digest(
            "remote qualification policy",
            &qualification_policy_digest(&edited).unwrap(),
            &entry.qualification_policy_digest,
        )
        .unwrap_err();
        assert!(error.to_string().contains("pins"), "{error}");
    }

    #[test]
    fn a_signed_testimony_is_accepted_only_inside_the_submission_window() {
        let issued = |at: &str| {
            Attestation::unsigned(
                "a".repeat(64),
                "qualification_testimony".into(),
                "policy".into(),
                at.to_owned(),
                None,
                serde_json::json!({}),
            )
        };
        let now =
            ryeos_effect_contract::rfc3339::parse_unix_seconds("2026-11-15T00:10:00Z").unwrap();
        assert_eq!(
            testimony_issue_time(&issued("2026-11-15T00:05:00Z"), now).unwrap(),
            "2026-11-15T00:05:00Z"
        );
        for at in ["2026-11-14T23:59:00Z", "2026-11-15T00:20:00Z", "yesterday"] {
            let error = testimony_issue_time(&issued(at), now).unwrap_err();
            assert!(
                error.to_string().contains("qualification_testimony_stale"),
                "{at}: {error}"
            );
        }
    }

    const NOW: &str = "2026-10-22T00:00:00Z";

    /// A node whose policy names the closure bounds the acceptance lookup
    /// needs and the given profile entries.
    fn profile_state(
        root: &std::path::Path,
        entries: Vec<RuntimeProductEntry>,
    ) -> (impl Sized, AppState) {
        let (owner, mut state) = crate::state::test_support::build(root).unwrap();
        state.node_policy = Arc::new(
            ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                Arc::new(NodeObjectClosurePolicy {
                    schema: 1,
                    max_roots: 256,
                    max_objects: 32_768,
                    max_blobs: 32_768,
                    max_object_bytes: 32 * 1024 * 1024,
                    max_total_object_bytes: 64 * 1024 * 1024,
                    max_blob_bytes: 128 * 1024 * 1024,
                    max_total_blob_bytes: 128 * 1024 * 1024,
                    max_response_bytes: 256 * 1024 * 1024,
                    max_links_per_object: 100_000,
                    local_verification: None,
                }),
                Arc::new(profile_policy(entries)),
            ]),
        );
        (owner, state)
    }

    /// The acceptance evidence a profile generation records for `entry`.
    fn profile_acceptance_evidence(
        f: &Fixture,
        entry: &RuntimeProductEntry,
    ) -> RemoteQualificationAcceptanceEvidence {
        let mut evidence = f.evidence.clone();
        evidence.attester_verifying_key = entry.attester_verifying_key;
        evidence.origin_node_verifying_key = entry.origin_node_verifying_key;
        evidence.acceptance_policy_digest = entry.acceptance_policy_digest.clone();
        evidence.issuer = RemoteQualificationAcceptanceIssuer::ProfileGeneration {
            generation_digest: "f".repeat(64),
            attester_principal: entry.attester.principal.clone(),
        };
        evidence
    }

    /// Sign `evidence` as this node's acceptance, store it and publish it as
    /// the head `head_name`. Returns the acceptance hash.
    fn publish_acceptance(
        state: &AppState,
        f: &Fixture,
        evidence: &RemoteQualificationAcceptanceEvidence,
        head_name: &str,
    ) -> String {
        let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
        let attestation = Attestation::unsigned(
            f.testimony.subject_hash.clone(),
            REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM.into(),
            REMOTE_QUALIFICATION_ACCEPTANCE_POLICY.into(),
            NOW.into(),
            f.testimony.expires_at.clone(),
            serde_json::to_value(evidence).unwrap(),
        )
        .sign(&signer)
        .unwrap();
        let authority = state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let stored = authority
            .cas_store()
            .unwrap()
            .put_object(&attestation.to_value())
            .unwrap();
        state
            .state_store
            .with_state_db(|db| {
                db.write_generic_head_ref(
                    REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE,
                    head_name,
                    &stored.hash,
                    &signer,
                    &guard,
                )
            })
            .unwrap();
        stored.hash
    }

    fn write_tombstone(state: &AppState, key: &str) {
        let authority = state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
        state
            .state_store
            .with_state_db(|db| {
                db.write_generic_head_ref(
                    REMOTE_QUALIFICATION_ACCEPTANCE_TOMBSTONE_HEAD_NAMESPACE,
                    key,
                    &"a".repeat(64),
                    &signer,
                    &guard,
                )
            })
            .unwrap();
    }

    fn typed_code(error: &anyhow::Error) -> &'static str {
        ProfileAcceptanceRefused::find(error)
            .unwrap_or_else(|| panic!("not a typed profile refusal: {error:#}"))
            .code()
    }

    #[test]
    fn an_operator_acceptance_is_not_a_profile_acceptance_for_an_entry() {
        let (f, entry) = profile_fixture();
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = profile_state(root.path(), vec![entry.clone()]);
        let authority = state.state_store.pinned_state_authority().unwrap();
        let limits = closure_limits(&state).unwrap();
        // An operator's acceptance of the same testimony is not the profile's.
        let coordinate = f.evidence.verify().unwrap().coordinate_id;
        publish_acceptance(&state, &f, &f.evidence, &coordinate);
        let error = find_profile_acceptance(&state, &authority, limits, &entry).unwrap_err();
        assert_eq!(typed_code(&error), RUNTIME_PRODUCT_ACCEPTANCE_MISSING);
    }

    #[test]
    fn the_profile_verifier_refuses_no_acceptance_two_acceptances_and_changed_keys() {
        let (f, entry) = profile_fixture();
        let verify = |state: &AppState, entry: &RuntimeProductEntry| {
            verify_current_profile_runtime_acceptance(
                state,
                &entry.runtime_item_ref,
                &entry.slot_id,
                entry,
                NOW,
            )
            .unwrap_err()
        };
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = profile_state(root.path(), vec![entry.clone()]);
        let error = verify(&state, &entry);
        assert_eq!(typed_code(&error), RUNTIME_PRODUCT_ACCEPTANCE_MISSING);

        let evidence = profile_acceptance_evidence(&f, &entry);
        let coordinate = f.evidence.verify().unwrap().coordinate_id;
        let hash = publish_acceptance(&state, &f, &evidence, &coordinate);
        let authority = state.state_store.pinned_state_authority().unwrap();
        let limits = closure_limits(&state).unwrap();
        let found = find_profile_acceptance(&state, &authority, limits, &entry).unwrap();
        assert_eq!(found.hash, hash);
        require_acceptance_keys_match_entry(&found.evidence, &entry).unwrap();

        // The entry now pins another attester key: nothing is verified with
        // the keys the acceptance stored.
        let mut rekeyed = entry.clone();
        rekeyed.attester_verifying_key = KeySigner::new(8).verifying_key().to_bytes();
        let error = verify(&state, &rekeyed);
        assert_eq!(typed_code(&error), RUNTIME_PRODUCT_KEYS_CHANGED);
        let mut rekeyed = entry.clone();
        rekeyed.origin_node_verifying_key = KeySigner::new(8).verifying_key().to_bytes();
        let error = verify(&state, &rekeyed);
        assert_eq!(typed_code(&error), RUNTIME_PRODUCT_KEYS_CHANGED);

        // A second acceptance naming the same entry makes it ambiguous.
        publish_acceptance(&state, &f, &evidence, &"e".repeat(64));
        let error = verify(&state, &entry);
        assert_eq!(typed_code(&error), RUNTIME_PRODUCT_ACCEPTANCE_AMBIGUOUS);

        // The entry must name the slot it is asked about.
        let error = verify_current_profile_runtime_acceptance(
            &state,
            "tool:fixtures/runtimes/other",
            &entry.slot_id,
            &entry,
            NOW,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("another runtime slot"),
            "{error}"
        );
    }

    /// A receiver acceptance policy that admits the fixture testimony.
    fn fixture_acceptance_policy(
        f: &Fixture,
        entry: &RuntimeProductEntry,
    ) -> RemoteQualificationAcceptancePolicy {
        let verified = f.evidence.verify().unwrap();
        let evidence = verified.evidence.product().unwrap();
        let artifact_digest = canonical_value_digest(
            &serde_json::to_value(&evidence.verifier.artifact_identity).unwrap(),
        )
        .unwrap();
        let mut holdings = vec![evidence.origin_holdings.verifier.clone()];
        holdings.extend(evidence.origin_holdings.worker.clone());
        holdings.sort();
        holdings.dedup();
        RemoteQualificationAcceptancePolicy {
            schema: ryeos_state::external_content::products::qualification_testimony::REMOTE_QUALIFICATION_ACCEPTANCE_POLICY_SCHEMA.into(),
            qualification_policy_ref: evidence.policy_source.canonical_ref.clone(),
            trusted_attesters: vec![entry.attester.clone()],
            required_claims: evidence.result.claims.clone(),
            allowed_claims: evidence.result.claims.clone(),
            accepted_verifier_definition_digests: vec![
                evidence.verifier.effective_definition_digest.clone(),
            ],
            accepted_verifier_artifact_digests: vec![artifact_digest],
            accepted_origin_holdings: holdings,
            allowed_lanes: vec![QualificationLane::Product],
            max_testimony_age_seconds: 7 * 24 * 60 * 60,
            max_clock_skew_seconds: 60,
        }
    }

    /// Run the common acceptance check for the fixture, with the keys and
    /// digests a caller would hand it.
    fn run_common_check(
        state: &AppState,
        f: &Fixture,
        entry: &RuntimeProductEntry,
        policy: &RemoteQualificationAcceptancePolicy,
        expected_acceptance_digest: &str,
        expected_qualification_digest: Option<&str>,
        guards: Option<ProfileAcceptanceGuards<'_>>,
    ) -> anyhow::Result<VerifiedRemoteQualificationTestimony> {
        let attestation = acceptance(f);
        let loaded =
            verify_acceptance_attestation(&attestation, &f.receiver.verifying_key()).unwrap();
        let verified = f.evidence.verify().unwrap();
        let origin_policy = verified.evidence.policy_source().clone();
        let attester_key = entry.attester_key().unwrap();
        let origin_node_key = entry.origin_node_key().unwrap();
        let claims = policy.required_claims.clone();
        require_current_acceptance(
            CurrentAcceptanceCheck {
                state,
                loaded: &loaded,
                attester_key: &attester_key,
                origin_node_key: &origin_node_key,
                origin_site_id: &entry.attester.origin_site_id,
                acceptance_policy: policy,
                expected_acceptance_policy_digest: expected_acceptance_digest,
                origin_policy: &origin_policy,
                expected_qualification_policy_digest: expected_qualification_digest,
                qualification_policy_ref: &origin_policy.canonical_ref,
                required_claims: &claims,
                received_product: None,
                profile_guards: guards,
                now: NOW,
            },
            || Ok(()),
            |_| Ok(()),
        )
    }

    #[test]
    fn the_common_check_serves_both_the_operator_and_the_profile_path() {
        use ryeos_engine::trust::{
            SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore,
        };
        let (f, entry) = profile_fixture();
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = profile_state(root.path(), vec![entry.clone()]);
        let policy = fixture_acceptance_policy(&f, &entry);
        let digest = policy.digest().unwrap();
        let verified = f.evidence.verify().unwrap();
        let qualification_digest =
            qualification_policy_digest(verified.evidence.policy_source()).unwrap();
        let tombstone_key = RemoteQualificationAcceptanceTombstone::key(
            &verified.coordinate_id,
            &entry.attester.principal,
            &entry.attester.origin_site_id,
        )
        .unwrap();
        let empty = TrustStore::empty();
        let guards = |trust_store| {
            Some(ProfileAcceptanceGuards {
                trust_store,
                tombstone_key: &tombstone_key,
            })
        };

        // Operator side: no profile guards, no qualification pin.
        run_common_check(&state, &f, &entry, &policy, &digest, None, None).unwrap();
        // Profile side: entry digests and guards, nothing revoked or released.
        run_common_check(
            &state,
            &f,
            &entry,
            &policy,
            &digest,
            Some(&qualification_digest),
            guards(&empty),
        )
        .unwrap();

        // Either side refuses a digest other than the expected one.
        for guarded in [false, true] {
            let error = run_common_check(
                &state,
                &f,
                &entry,
                &policy,
                &"0".repeat(64),
                None,
                guarded.then(|| guards(&empty)).flatten(),
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("changed since acceptance"),
                "{error}"
            );
        }
        let error = run_common_check(
            &state,
            &f,
            &entry,
            &policy,
            &digest,
            Some(&"0".repeat(64)),
            guards(&empty),
        )
        .unwrap_err();
        assert!(error.to_string().contains("pins"), "{error}");

        // A revoked key refuses the profile side only.
        let node = KeySigner::new(11).verifying_key();
        let revoked = TrustStore::from_registry(
            node,
            vec![SignerRecord::new(
                &entry.attester_key().unwrap(),
                "profile-test",
                SignerRole::ProjectAuthor,
                SignerScope::authoring_default(),
                SignerStatus::Revoked,
            )],
        )
        .unwrap();
        let error = run_common_check(
            &state,
            &f,
            &entry,
            &policy,
            &digest,
            Some(&qualification_digest),
            guards(&revoked),
        )
        .unwrap_err();
        assert!(error.to_string().contains("is revoked"), "{error}");
        run_common_check(&state, &f, &entry, &policy, &digest, None, None).unwrap();

        // A release tombstone refuses the profile side only.
        write_tombstone(&state, &tombstone_key);
        let error = run_common_check(
            &state,
            &f,
            &entry,
            &policy,
            &digest,
            Some(&qualification_digest),
            guards(&empty),
        )
        .unwrap_err();
        assert!(error.to_string().contains("released"), "{error}");
        run_common_check(&state, &f, &entry, &policy, &digest, None, None).unwrap();
    }

    #[test]
    fn a_profile_acceptance_is_not_selectable_by_a_binding_or_a_selection() {
        let (f, entry) = profile_fixture();
        require_selectable_acceptance(&f.evidence).unwrap();
        let error =
            require_selectable_acceptance(&profile_acceptance_evidence(&f, &entry)).unwrap_err();
        assert_eq!(typed_code(&error), PROFILE_ACCEPTANCE_NOT_SELECTABLE);
        let wrapped = error.context("select");
        assert_eq!(typed_code(&wrapped), PROFILE_ACCEPTANCE_NOT_SELECTABLE);
    }
}
