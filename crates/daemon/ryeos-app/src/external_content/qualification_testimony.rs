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
    MAX_REMOTE_QUALIFICATION_TESTIMONY_AGE_SECONDS, QualificationLane,
    REMOTE_QUALIFICATION_ACCEPTANCE_CLAIM, REMOTE_QUALIFICATION_ACCEPTANCE_EVIDENCE_SCHEMA,
    REMOTE_QUALIFICATION_ACCEPTANCE_POLICY, REMOTE_QUALIFICATION_TESTIMONY_HEAD_NAMESPACE,
    RemoteQualificationAcceptanceEvidence, RemoteQualificationAcceptancePolicy,
    RemoteQualificationAcceptanceSuperseded, RemoteQualificationEvidence,
    RemoteQualificationTestimonyBody, VerifiedRemoteQualificationTestimony, admit,
    verify_remote_qualification_testimony,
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

/// A different testimony or acceptance policy is offered for a coordinate that
/// already holds an acceptance. Accepted testimony is immutable there, so only
/// re-qualification at the origin cures it; the answer names the incumbent
/// acceptance, which is a content hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedTestimonyImmutable {
    message: String,
}

impl AcceptedTestimonyImmutable {
    pub const CODE: &'static str = ryeos_state::caller_refusal::ACCEPTED_TESTIMONY_IMMUTABLE.code;

    pub fn new(coordinate_id: &str, incumbent_hash: &str) -> Self {
        Self {
            message: format!(
                "a different remote qualification testimony or acceptance policy is already accepted at coordinate {coordinate_id} as acceptance {incumbent_hash}; accepted testimony is immutable at its coordinate, so re-qualification at the origin is the remedy, not a re-signed testimony"
            ),
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

impl std::fmt::Display for AcceptedTestimonyImmutable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AcceptedTestimonyImmutable {}

fn selection_refused(message: &str) -> anyhow::Error {
    anyhow::Error::new(SelectedQualificationRefused::new(message))
}

/// A testimony the origin has derived and the operator has yet to sign. The
/// daemon holds no operator key: the operator signs
/// [`Attestation::signing_bytes`] of `unsigned` where the key lives and
/// submits the result, which [`finish_testimony_export`] verifies.
#[derive(Debug, Clone)]
pub struct TestimonyPreparation {
    pub unsigned: Attestation,
    pub coordinate_id: String,
    /// The key that owns the qualification and is asked to sign.
    pub issuer: TestimonyIssuer,
}

/// The key a testimony is issued under: the owner of the qualification it
/// speaks to. The node holds no such key; it knows the public half from the
/// key's own node-signed grant.
#[derive(Debug, Clone)]
pub struct TestimonyIssuer {
    pub principal: String,
    pub fingerprint: String,
    pub key: lillux::crypto::PublicKey,
}

fn testimony_issuer(state: &AppState, owner_principal: &str) -> anyhow::Result<TestimonyIssuer> {
    let fingerprint = owner_principal
        .strip_prefix("fp:")
        .context("the qualification's owner is not a fingerprint principal")?;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )?
    .context(
        "the qualification's owner key holds no current grant, so it cannot issue a testimony",
    )?;
    Ok(TestimonyIssuer {
        principal: owner_principal.to_owned(),
        fingerprint: fingerprint.to_owned(),
        key: grant.public_key,
    })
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
    // The qualification is exported for the identity that owns it; whether
    // this caller may export it was judged at the gate against that record.
    let owner_principal =
        super::qualification_owner::qualification_owner_key(state, qualification_hash)?
            .ok_or_else(|| {
                crate::handler_error::typed_refusal(
                    "qualification_absent",
                    404,
                    "the hash names no qualification published on this node",
                )
            })?;
    let issuer = testimony_issuer(state, &owner_principal)?;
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
        unsigned: body.prepare(&issuer.fingerprint, now.to_owned(), expires_at)?,
        coordinate_id: witness.coordinate_id,
        issuer,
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
    let owner_principal =
        super::qualification_owner::qualification_owner_key(state, qualification_hash)?
            .ok_or_else(|| {
                crate::handler_error::typed_refusal(
                    "qualification_absent",
                    404,
                    "the hash names no qualification published on this node",
                )
            })?;
    let issuer = testimony_issuer(state, &owner_principal)?;
    let published = load_current_qualified_content(
        state,
        context,
        &owner_principal,
        &selection.activation_ref,
        &selection.coordinate_id,
        qualification_hash,
        &selection.manifest_hash,
    )?;
    ensure!(
        published.coordinate_id == selection.coordinate_id
            && published.attestation_hash == qualification_hash
            && published.evidence.purpose.owner_fingerprint == owner_principal,
        "published content qualification differs from the requested coordinate or owner"
    );
    let expires_at = testimony_expiry(&published.attestation, now)?;
    let body = RemoteQualificationTestimonyBody::new_content(
        published.attestation.clone(),
        state.threads.site_id().to_owned(),
        selection.activation_ref.clone(),
        acceptance_policy_ref.to_owned(),
    )?;
    Ok(TestimonyPreparation {
        unsigned: body.prepare(&issuer.fingerprint, now.to_owned(), expires_at)?,
        coordinate_id: published.coordinate_id,
        issuer,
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
        operator: prepared.issuer.principal.clone(),
        reason,
    };
    let signature = base64::engine::general_purpose::STANDARD
        .decode(&signed.signature)
        .map_err(|error| bad_signature(format!("the signature is not base64: {error}")))?;
    let testimony = RemoteQualificationTestimonyBody::finish(
        prepared.unsigned,
        &signature,
        &prepared.issuer.key,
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
pub fn accept_testimony(
    state: &AppState,
    origin_node_key: &lillux::crypto::PublicKey,
    testimony: Attestation,
    now: &str,
) -> anyhow::Result<TestimonyAcceptance> {
    require_unguarded_resolution("remote qualification testimony acceptance")?;
    // The testimony names its owner; whether this caller may accept testimony
    // about that identity was judged at the gate. The signature below is
    // checked under that owner's own key, so a body whose owner was edited
    // after signing verifies nowhere and writes nothing.
    let owner_principal = testimony.issuer.clone();
    let owner_principal = owner_principal.as_str();
    let grant = current_attester_grant(state, owner_principal)?;
    let verified = verify_remote_qualification_testimony(&testimony, &grant.key, origin_node_key)?;
    ensure!(
        verified.evidence.owner_principal() == owner_principal,
        "remote qualification belongs to another owner"
    );
    let policy = resolve_acceptance_policy(state, &verified.body.acceptance_policy_ref)?;
    policy.require_lane(verified.lane())?;
    let origin_policy =
        resolve_current_bundle_qualification_policy(state, &policy.qualification_policy_ref)?;
    require_origin_policy(&verified.evidence, &origin_policy, &policy.required_claims)?;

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
        &grant.origin_site_id,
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
        acceptance_policy_digest: policy.digest()?,
        attester_verifying_key: grant.key.raw_bytes().try_into().unwrap(),
        origin_node_verifying_key: origin_node_key.raw_bytes().try_into().unwrap(),
        accepted_claims: accepted.claims.clone(),
        rederived: verified.lane().rederived(),
        asserted: verified.lane().asserted(),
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

    let node_key = state.identity.verifying_key().clone();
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
        if incumbent.evidence != evidence {
            return Err(anyhow::Error::new(AcceptedTestimonyImmutable::new(
                &accepted.coordinate_id,
                &incumbent.hash,
            )));
        }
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
    ensure!(
        loaded.evidence.acceptance_policy_ref == remote.acceptance_policy_ref,
        "remote qualification acceptance was made under a different policy"
    );
    ensure!(
        loaded.evidence.lane == QualificationLane::Product,
        "remote qualification acceptance is not a product acceptance"
    );
    acceptance_policy
        .require_unchanged_since_acceptance(&loaded.evidence.acceptance_policy_digest)?;
    let product = product.context("remote product acceptance has no received product")?;
    // The live grant keys re-verify the testimony: a rotated or revoked
    // attester or origin node key stops launches here even though the
    // retained keys still verify.
    let origin_node_key = loaded.evidence.origin_node_key()?;
    require_current_origin_node_grant(state, &origin_node_key, &grant.origin_site_id)?;
    let live = verify_remote_qualification_testimony(
        &loaded.evidence.testimony,
        &grant.key,
        &origin_node_key,
    )?;
    let live_evidence = live.evidence.product()?;
    ensure!(
        live.body.qualification_attestation_hash == binding.attestation_hash
            && live.testimony.issuer == binding.owner_principal
            && live_evidence.result.subject_manifest_hash == expected_manifest_hash,
        "remote qualification differs from the signed runtime binding"
    );
    require_received_product_join(&product, live_evidence)?;
    require_origin_policy(
        &live.evidence,
        &origin_policy,
        &binding.qualification.required_claims,
    )?;
    admit(
        &acceptance_policy,
        &remote.acceptance_policy_ref,
        &live,
        &grant.origin_site_id,
        policy_ref,
        &binding.qualification.required_claims,
        &lillux::time::iso8601_now(),
    )?;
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
/// identity, the content this node would run. The testimony's attester must
/// be the selected product's owner.
pub(crate) fn verify_current_remote_selection_testimony(
    state: &AppState,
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
    acceptance_policy
        .require_unchanged_since_acceptance(&loaded.evidence.acceptance_policy_digest)?;
    let accepted_product =
        accepted_product.context("remote product acceptance has no received product")?;
    if accepted_product.attestation_hash != product.attestation_hash {
        return Err(selection_refused(
            "remote qualification acceptance names a different received product",
        ));
    }
    // The live grant keys re-verify the testimony: a rotated or revoked
    // attester or origin node key stops selection here even though the
    // retained keys still verify.
    let origin_node_key = loaded.evidence.origin_node_key()?;
    require_current_origin_node_grant(state, &origin_node_key, &grant.origin_site_id)?;
    let live = verify_remote_qualification_testimony(
        &loaded.evidence.testimony,
        &grant.key,
        &origin_node_key,
    )?;
    let evidence = live.evidence.product()?;
    if live.testimony.issuer != owner_principal {
        return Err(selection_refused(
            "the remote product testimony's attester is not the selected product's owner",
        ));
    }
    if live.body.qualification_attestation_hash != qualification_hash {
        return Err(selection_refused(
            "remote product testimony differs from the selected qualification",
        ));
    }
    require_selected_source_is_accepted(&selector.witness_source, &loaded.evidence)?;
    require_received_product_join(product, evidence)?;
    require_origin_policy(
        &live.evidence,
        &origin_policy,
        &relationship.qualification.required_claims,
    )?;
    admit(
        &acceptance_policy,
        &remote.acceptance_policy_ref,
        &live,
        &grant.origin_site_id,
        policy_ref,
        &relationship.qualification.required_claims,
        &lillux::time::iso8601_now(),
    )?;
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

pub(crate) struct AttesterGrant {
    key: lillux::crypto::PublicKey,
    origin_site_id: String,
}

/// The attester must hold a current node-signed `remote_principal` grant. Its
/// key and configured origin site come from that grant alone.
pub(crate) fn current_attester_grant(
    state: &AppState,
    principal: &str,
) -> anyhow::Result<AttesterGrant> {
    let fingerprint = principal
        .strip_prefix("fp:")
        .context("remote qualification attester is not a fingerprint principal")?;
    lillux::crypto::Fingerprint::parse(fingerprint).map_err(|error| {
        anyhow::anyhow!("remote qualification attester is not canonical: {error}")
    })?;
    let grant = crate::operator_authority::current_grant(
        state,
        fingerprint,
        "remote qualification attester",
    )?;
    ensure!(
        grant.principal_class == AuthorizedKeyPrincipalClass::RemotePrincipal,
        "remote qualification attester must hold a remote_principal grant"
    );
    let origin_site_id = grant
        .configured_origin_site_id
        .clone()
        .context("remote qualification attester grant has no configured origin site")?;
    Ok(AttesterGrant {
        key: grant.public_key,
        origin_site_id,
    })
}

/// The origin node key retained at acceptance must still hold a current
/// node-signed `remote_node` grant for the attester's site.
fn require_current_origin_node_grant(
    state: &AppState,
    origin_node_key: &lillux::crypto::PublicKey,
    origin_site_id: &str,
) -> anyhow::Result<()> {
    let grant = crate::operator_authority::current_grant(
        state,
        &lillux::crypto::fingerprint(origin_node_key),
        "remote qualification origin node",
    )?;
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
    origin_key: &lillux::crypto::PublicKey,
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
        if received.origin_verifying_key != origin_key.raw_bytes() {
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
        .ok_or_else(|| ryeos_state::caller_refusal::QUALIFIED_PRODUCT_NOT_RECEIVED.into_error())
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
    node_key: &lillux::crypto::PublicKey,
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

    struct KeySigner(lillux::crypto::Ed25519SigningKey, String);

    impl KeySigner {
        fn new(seed: u8) -> Self {
            let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
            let fingerprint = lillux::crypto::fingerprint(&key.public_key());
            Self(key, fingerprint)
        }
    }

    impl Signer for KeySigner {
        fn sign(&self, bytes: &[u8]) -> Vec<u8> {
            self.0.sign(bytes).as_bytes().to_vec()
        }
        fn fingerprint(&self) -> &str {
            &self.1
        }
        fn verifying_key(&self) -> lillux::crypto::PublicKey {
            self.0.public_key()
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
            "origin-site".into(),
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
            attester_verifying_key: attester.verifying_key().raw_bytes().try_into().unwrap(),
            origin_node_verifying_key: origin_node.verifying_key().raw_bytes().try_into().unwrap(),
            accepted_claims: body.asserted_claims.clone(),
            rederived: QualificationLane::Product.rederived(),
            asserted: QualificationLane::Product.asserted(),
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
                    schema: 2,
                    max_roots: 256,
                    max_objects: 32_768,
                    max_blobs: 32_768,
                    max_object_bytes: 32 * 1024 * 1024,
                    max_total_object_bytes: 64 * 1024 * 1024,
                    max_blob_bytes: 128 * 1024 * 1024,
                    max_total_blob_bytes: 128 * 1024 * 1024,
                    max_response_bytes: 256 * 1024 * 1024,
                    max_links_per_object: 100_000,
                    restore_history_walk_limit: 10_000,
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
        assert_eq!(f.testimony.issuer, owner);
        let error = accept_testimony(
            &state,
            &f.origin_node.verifying_key(),
            f.testimony.clone(),
            "2026-10-22T00:00:00Z",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no grant file for the remote qualification attester key")
        );
        // A testimony whose owner was edited after signing names an owner
        // whose key did not sign it: it is refused and nothing is written.
        let mut forged = f.testimony;
        forged.issuer = format!("fp:{}", "1".repeat(64));
        assert!(
            accept_testimony(
                &state,
                &f.origin_node.verifying_key(),
                forged,
                "2026-10-22T00:00:00Z",
            )
            .is_err()
        );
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
        assert!(
            error
                .to_string()
                .contains("no grant file for the remote qualification attester key")
        );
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
        assert!(
            error
                .to_string()
                .contains("no grant file for the remote qualification attester key")
        );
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
        let check = |selector: &ProductSelection, relationship: &ProductRelationship| {
            verify_current_remote_selection_testimony(
                &state,
                &authority,
                limits,
                selector,
                relationship,
                &product,
            )
            .unwrap_err()
            .to_string()
        };
        assert!(check(&selector, &relationship).contains("names no remote testimony"));
        selector.remote_testimony = Some(
            ryeos_state::external_content::products::composition::ProductSelectionRemoteTestimony {
                acceptance_hash,
                acceptance_policy_ref: ACCEPTANCE_REF.into(),
            },
        );
        let unqualified = selection_fixture_relationship(None);
        assert!(check(&selector, &unqualified).contains("requires a signed qualification policy"));
        // Without a current node-signed grant for the testimony's attester,
        // nothing about the testimony is consulted.
        assert!(
            check(&selector, &relationship)
                .contains("no grant file for the remote qualification attester key")
        );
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
}
