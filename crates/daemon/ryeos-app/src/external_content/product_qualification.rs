//! Proof construction for independently completed retained-product verifiers.
//!
//! This module does not launch a verifier or grant consumer access. It
//! authenticates an exact current product witness, selects policy only from
//! that witness's signed relationship, projects facts from an already
//! completed admitted verifier, and can publish that immutable testimony.

#[cfg(test)]
#[path = "product_qualification/auxiliary_admission_tests.rs"]
mod auxiliary_admission_tests;
#[cfg(test)]
#[path = "product_qualification/consumer_definition_tests.rs"]
mod consumer_definition_tests;
pub(super) mod content_proof;
pub mod launch;
mod mechanism_probe;
pub use mechanism_probe::{CapturedMechanismProbeSource, capture_root_mechanism_probe_source};
mod worker_launch_contract;
pub use worker_launch_contract::{
    QualificationWorkerCredentialRequirement, QualificationWorkerLaunchContract,
};
mod retained_verifier;
mod sealed_authority;
#[cfg(test)]
#[path = "product_qualification/sealed_authority_tests.rs"]
mod sealed_authority_tests;
pub(crate) use execution_evidence::{
    AuthenticatedConsumerRoot, authenticate_consumer_callback_root, authenticate_consumer_root,
};
pub(super) mod runtime_identity;

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_engine::contracts::{
    EffectivePrincipal, ExecutionHints, ItemSourceRoot, ItemSpace, LogicalProject,
    LogicalProjectAbsence, PlanContext, Principal, ProjectContext, SubjectResolutionAuthority,
};
use ryeos_engine::external_content::{
    EXTERNAL_REALIZATIONS_DERIVED_KEY, insert_resolved_product_selections,
    resolved_external_product_selections,
};
use ryeos_engine::resolution::{ResolutionOutput, TrustClass};
use ryeos_state::external_content::products::ProductShape;
use ryeos_state::external_content::products::composition::{
    AdmittedProductQualification, ProductSelection, ProductSelectionInput, ProductSelectionInputs,
    ProductSelectionTarget, ResolvedExternalProductSelections,
};
use ryeos_state::external_content::products::producer_recipe::ProducerExecutableSource;
use ryeos_state::external_content::products::publication::{
    ProductCaptureCoordinate, load_product_attestation_value,
};
use ryeos_state::external_content::products::qualification::{
    OriginHolding, PRODUCT_QUALIFICATION_EVIDENCE_SCHEMA, ProductProducerRecipeSourceIdentity,
    ProductQualificationBundleDefinitionIdentity, ProductQualificationConsumerContentIdentity,
    ProductQualificationConsumerDefinitionIdentity,
    ProductQualificationConsumerRuntimeMemberIdentity, ProductQualificationEvidence,
    ProductQualificationOriginHoldings, ProductQualificationPolicySource,
    ProductQualificationResult, ProductQualificationVerifier, QualificationRefused,
    VerifierProcessSettlementAuthority,
};
use ryeos_state::external_content::products::qualification_publication::{
    QualificationCoordinate, QualificationWitnessLookup, VerifiedQualificationWitness,
    lookup_qualification_witness_hash_guarded, publish_qualification_witness,
};
use ryeos_state::external_content::products::transfer::ProductWitnessSource;
use ryeos_state::external_content::runtime_member::exact_runtime_member_hash;
use ryeos_state::external_execution::qualification_session::AdmittedExternalQualificationSessionProgram;
use ryeos_state::objects::{
    Attestation, ExecutableSearchPathEntry, ExternalContentKind, ExternalContentMode,
    ExternalContentRealizationSet, SOURCE_CLOSURE_DERIVED_KEY, SessionProcessEnvironmentValue,
    ThreadSnapshot, ThreadStatus, canonical_value_digest,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::handler_context::HandlerContext;
use crate::state::AppState;
use ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;

const QUALIFICATION_POLICY_FIELD: &str = "product_qualification_policy";
const PRODUCER_RECIPE_FIELD: &str = "product_producer_recipe";

/// Exact current identity reconstructed without publishing or launching a
/// verifier. Execution mechanics come from its signed schema, not its kind name.
///
/// This value carries no CAS mutation guard. It is produced by unguarded
/// resolution and holds only digests, identities and an Engine handle; any
/// caller that needs a state fact to hold under a guard must re-read that fact
/// by exact hash after acquiring its own guard.
pub(super) struct CurrentBundleVerifierIdentity {
    /// Pre-realization identity of the exact signed Bundle verifier admitted
    /// while resolving the current policy/product relationship.
    pub admitted_definition_digest: String,
    pub effective_definition_digest: String,
    pub artifact_identity: ryeos_state::objects::AdmittedLaunchArtifactIdentity,
    /// The re-derived execution plan with every process timeout left out,
    /// and its hash, for a direct verifier; `None` for a managed one, which
    /// has no plan. A launch clamps that timeout to its caller's deadline and
    /// a re-derivation does not, so the two plans are compared on this.
    pub comparable_plan: Option<crate::thread_lifecycle::ComparablePlan>,
    pub request_engine: Arc<ryeos_engine::engine::Engine>,
    // The snapshot path and overlay Engine remain valid through downstream
    // evidence projection and participant identity checks.
    _project_context_lease: Option<Box<dyn QualificationProjectContextLease>>,
    resolution: ResolutionOutput,
    realizations: ExternalContentRealizationSet,
}

/// Run one state-only segment under a fresh shared CAS mutation guard.
///
/// The guard owns a descriptor-backed lock and therefore a fork-sensitive
/// descriptor lease. While any thread retains such a lease, process creation
/// everywhere in the daemon waits, and process creation from the retaining
/// thread is refused outright. Qualification interleaves state reads with
/// Engine resolution, composition, parsing and evidence projection, all of
/// which start handler processes. Each guard is therefore confined to a
/// segment that only reads, verifies or stages state; the closure must not
/// resolve, compose, parse or project anything.
///
/// A shared guard excludes only exclusive CAS owners: mark-and-sweep and
/// maintenance such as execution-history reset or a binding-epoch change. It
/// never serialized against ordinary publishers, which could always move
/// their heads while a shared guard was held. Releasing the guard between
/// segments therefore admits one new interleaving only: an exclusive owner
/// running between two segments. Each segment reads by exact hash or
/// re-authenticates the current head and refuses when the object is absent or
/// different, and every caller that publishes or admits a result re-reads the
/// facts that result names in a final guarded segment. Such a step can
/// therefore make qualification fail, but cannot make it accept state that
/// differs from what it names.
pub(in crate::external_content) fn with_state_guard<T>(
    authority: &ryeos_state::PinnedStateAuthority,
    segment: impl FnOnce(&ryeos_state::CasMutationGuard) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let value = segment(&guard)?;
    authority.ensure_guard(&guard)?;
    Ok(value)
}

/// Refuse to enter a phase that can start handler processes while this
/// thread retains fork-sensitive descriptor authority, such as a CAS mutation
/// guard. Process creation would refuse later anyway; refusing here names the
/// owning phase instead of a composer or parser deep inside it.
pub(in crate::external_content) fn require_unguarded_resolution(phase: &str) -> anyhow::Result<()> {
    if lillux::current_thread_retains_fork_sensitive_descriptors()
        || ryeos_state::recovery::cas_mutation_guard_held_on_current_thread()
    {
        bail!(
            "{phase} refused: the calling thread retains a CAS mutation guard or other fork-sensitive descriptor authority, and this phase starts handler processes; resolve before acquiring the guard"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct MeasuredQualificationAuthority {
    pub qualified_product_witness_hash: String,
    pub qualified_product_owner_principal: String,
    pub qualification_signer_public_key: [u8; 32],
    pub qualification_signer_fingerprint: String,
    pub qualification_policy: ProductQualificationPolicySource,
    pub qualification_verifier_effective_definition_digest: String,
    pub qualification_verifier_artifact_identity:
        ryeos_state::objects::AdmittedLaunchArtifactIdentity,
    pub required_qualification_claims: Vec<String>,
}

#[derive(Clone, Copy)]
pub(in crate::external_content) enum CurrentVerifierContent<'a> {
    Root(Option<&'a ResolvedExternalProductSelections>),
    Inherited(&'a ExternalContentRealizationSet),
}

#[derive(Clone, Copy)]
pub(in crate::external_content) struct CurrentVerifierContext<'a> {
    pub(in crate::external_content) content: CurrentVerifierContent<'a>,
    pub(in crate::external_content) logical_project_root: Option<&'a std::path::Path>,
    /// Binding identity belongs to the authority sealed at verifier admission.
    /// A Bundle-owned executable can still have generation-scoped product
    /// bindings when its relationship Configs came from a pinned project.
    pub(in crate::external_content) binding_subject_authority:
        Option<&'a ryeos_engine::contracts::SubjectResolutionAuthority>,
    /// Exact sealed launch request owning project and engine authority.
    pub(in crate::external_content) sealed_request:
        Option<&'a crate::thread_lifecycle::SealedRootExecutionRequest>,
    /// The verified run whose own record sealed that request. A pinned
    /// verifier snapshot is reachable only through this run's record.
    pub(in crate::external_content) verified_thread_id: Option<&'a str>,
    pub(in crate::external_content) project_context_resolver:
        Option<&'a dyn QualificationProjectContextResolver>,
    /// Fresh selected-slot launch has already passed normal dispatch
    /// preflight. Re-resolve current D1/D2 against that exact retained pinned
    /// admission rather than inventing a projectless context.
    pub(in crate::external_content) pinned_admission:
        Option<&'a QualificationPinnedAdmissionContext<'a>>,
}

pub struct QualificationPinnedAdmissionContext<'a> {
    pub plan_context: &'a ryeos_engine::contracts::PlanContext,
    pub request_engine: &'a Arc<ryeos_engine::engine::Engine>,
    pub project_binding: &'a crate::thread_lifecycle::AdmittedProjectBinding,
    pub project_root: &'a Path,
    pub project_authority: &'a ryeos_state::objects::ExecutionProjectAuthority,
}

/// Finalize the verifier identities only after normal root dispatch preflight
/// has admitted the daemon-derived selected Root product under an exact pinned
/// read-only snapshot. D1 comes from root admission; D2 is rebuilt through the
/// same current-verifier finalization path used by qualification proof.
pub fn finalize_pinned_qualification_launch(
    state: &AppState,
    context: &HandlerContext,
    prepared: &mut launch::PreparedProductQualificationLaunch,
    admission: &crate::thread_lifecycle::RootExecutionAdmission,
    request_engine: &Arc<ryeos_engine::engine::Engine>,
    plan_context: &PlanContext,
    project_binding: &crate::thread_lifecycle::AdmittedProjectBinding,
    project_root: &Path,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    project_context_resolver: &dyn QualificationProjectContextResolver,
) -> anyhow::Result<()> {
    use ryeos_state::objects::{ExecutionProjectAuthority, PinnedProjectRealization};

    if !Arc::ptr_eq(admission.request_engine(), request_engine) {
        bail!("qualification finalization Engine differs from the admitted request Engine");
    }
    let snapshot_hash = prepared
        .pinned_snapshot_hash
        .as_deref()
        .context("pinned qualification launch has no selected snapshot")?;
    let ExecutionProjectAuthority::PinnedGeneration {
        snapshot_hash: authority_hash,
        realization: PinnedProjectRealization::ReadOnly,
        workspace_outputs: None,
        ..
    } = project_authority
    else {
        bail!("qualification verifier launch requires read-only pinned authority");
    };
    let admitted_plan = admission.plan_context();
    if authority_hash != snapshot_hash
        || !matches!(
            &plan_context.project_context,
            ProjectContext::SnapshotHash { hash } if hash == snapshot_hash
        )
        || plan_context.subject_resolution_authority
            != (SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: snapshot_hash.to_owned(),
            })
        || admission.project_authority() != project_authority
        || admitted_plan.requested_by != plan_context.requested_by
        || admitted_plan.project_context != plan_context.project_context
        || admitted_plan.subject_resolution_authority != plan_context.subject_resolution_authority
        || admitted_plan.current_site_id != plan_context.current_site_id
        || admitted_plan.origin_site_id != plan_context.origin_site_id
        || admitted_plan.execution_hints != plan_context.execution_hints
        || admitted_plan.scheduled_fire != plan_context.scheduled_fire
        || admitted_plan.validate_only != plan_context.validate_only
        || admission.product_selections() != &prepared.product_selections
        || project_binding.exact_authority() != project_authority
        || project_binding.subject_resolution_authority()
            != &plan_context.subject_resolution_authority
    {
        bail!("qualification root admission differs from its exact read-only snapshot request");
    }
    ryeos_state::external_content::products::composition::validate_product_selection_inputs(
        &prepared.product_selections,
    )?;
    let selected_input = prepared
        .product_selections
        .iter()
        .find(|input| {
            input.selection.declaration_id == prepared.policy_source.policy.subject_declaration_id
        })
        .context("pinned qualification lost its daemon-derived subject selector")?;
    if !matches!(selected_input.target, ProductSelectionTarget::Root {})
        || selected_input.selection.declaration_id
            != prepared.policy_source.policy.subject_declaration_id
        || selected_input.selection.witness_hash != prepared.product_witness_hash
        || selected_input.selection.witness_source != prepared.witness_source
        || selected_input.selection.qualification_hash.is_some()
    {
        bail!("pinned qualification Root selector differs from signed policy subject and witness");
    }

    // RootExecutionAdmission retains caller-independent selectors, while its
    // ResolutionOutput remains the pre-selection D0 composition. Resolve the
    // selector through the ordinary product-composition authority here: that
    // rechecks the signed relationship, exact pinned-project binding, witness,
    // and consumer slot instead of assuming dispatch preflight projected a
    // resolved selection into the root ResolutionOutput.
    let subject_authority = &plan_context.subject_resolution_authority;
    // The pinned authority's logical project, when it states one. A pinned
    // verifier lane may legitimately state none (its tools are judged by
    // bundle trust), so an absent root is not refused here.
    let roots = request_engine.resolution_roots(
        Some(project_root.to_path_buf()),
        project_authority.signer_project(),
    );
    let selectors = prepared
        .product_selections
        .iter()
        .map(|input| match &input.target {
            ProductSelectionTarget::Root {} => Ok(input.selection.clone()),
            _ => bail!("pinned qualification admission contains a non-Root product selector"),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut selected_resolution = admission.resolution_output().clone();
    let retained = crate::external_content::product_composition::
        select_products_with_project_context_resolver(
            state,
            context,
            request_engine,
            &roots,
            subject_authority,
            &mut selected_resolution,
            &selectors,
            Some(project_context_resolver),
        )?;
    if retained.len() != prepared.product_selections.len() {
        bail!("pinned qualification admission resolved an unexpected Root selection count");
    }
    let selected = retained
        .get(&prepared.policy_source.policy.subject_declaration_id)
        .context("pinned qualification admission lost its signed inner subject slot")?;
    if selected.witness_hash != prepared.product_witness_hash
        || selected.witness_source != prepared.witness_source
        || selected.manifest_hash != prepared.subject_manifest_hash
        || selected.qualification.is_some()
        || selected.relationship.qualification.policy_ref.is_some()
    {
        bail!(
            "pinned qualification resolved subject differs from the authenticated unqualified witness"
        );
    }

    let admitted_definition_digest = admission
        .resolution_output()
        .effective_definition_digest()?
        .as_str()
        .to_owned();
    // Verifier resolution starts handler processes, so this caller holds no
    // CAS guard across it. It keeps only the returned D1/D2 digests, which are
    // compared with root admission here and sealed by the accepted-launch
    // owner afterwards; no CAS object read here must survive past this call.
    let authority = state.state_store.pinned_state_authority()?;
    let current = resolve_current_bundle_verifier_identity_against_admitted(
        state,
        &authority,
        context,
        &prepared.policy_source.policy.verifier_ref,
        &prepared.policy_source.policy.verifier_parameters,
        CurrentVerifierContext {
            content: CurrentVerifierContent::Root(Some(&retained)),
            // Plan identity uses the same stable root as the admitted direct
            // execution closure. `project_root` remains the exact materialized
            // snapshot used for source and binding admission above.
            logical_project_root: Some(Path::new(
                ryeos_state::objects::ADMITTED_DIRECT_PROJECT_ROOT,
            )),
            binding_subject_authority: Some(&plan_context.subject_resolution_authority),
            sealed_request: None,
            verified_thread_id: None,
            project_context_resolver: Some(project_context_resolver),
            pinned_admission: Some(&QualificationPinnedAdmissionContext {
                plan_context,
                request_engine,
                project_binding,
                project_root,
                project_authority,
            }),
        },
        Some(admission.resolution_output()),
    )?;
    if current.admitted_definition_digest != admitted_definition_digest {
        bail!("pinned qualification verifier current D1 differs from root admission");
    }
    prepared.verifier_admitted_definition_digest = Some(admitted_definition_digest);
    prepared.verifier_realized_definition_digest = Some(current.effective_definition_digest);
    Ok(())
}

pub(super) mod execution_evidence;

/// Coordinates only. Policy, claims, verifier identity, subject and result all
/// come from authenticated retained state rather than this request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationRequest {
    pub witness_hash: String,
    pub witness_source: ProductWitnessSource,
    pub relationship_name: String,
    pub verifier_chain_root_id: String,
    pub verifier_thread_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationResponse {
    pub qualification_hash: String,
    pub coordinate_id: String,
    pub idempotent: bool,
}

/// App-owned boundary for rebuilding a current verifier against the exact
/// immutable project generation sealed by its admitted launch capsule.
/// `ryeos-app` deliberately does not depend on the executor crate; the API
/// implements this using executor's existing read-only snapshot resolver.
pub trait QualificationProjectContextResolver: Send + Sync + 'static {
    fn resolve_read_only_snapshot(
        &self,
        verified_thread_id: &str,
        snapshot_hash: &str,
        display_path: &Path,
        operation_id: &str,
    ) -> anyhow::Result<Box<dyn QualificationProjectContextLease>>;
}

/// A retained read-only snapshot materialization. The lease must outlive all
/// current resolution and artifact-identity checks that consume its Engine or
/// path; returning only a pathname would discard the cache-generation guard.
pub trait QualificationProjectContextLease {
    fn snapshot_hash(&self) -> &str;
    fn original_path(&self) -> &Path;
    fn effective_path(&self) -> &Path;
    fn request_engine(&self) -> &Arc<ryeos_engine::engine::Engine>;
    fn pinned_materialization(&self) -> &ryeos_state::PinnedProjectMaterialization;
    fn workspace_lifeline(&self) -> &Arc<crate::temp_dir_guard::TempDirGuard>;
}

impl ProductQualificationRequest {
    fn validate(&self) -> anyhow::Result<()> {
        require_canonical_hash("product witness", &self.witness_hash)?;
        self.witness_source.validate()?;
        require_bounded_name("product relationship", &self.relationship_name)?;
        ryeos_runtime::validate_runtime_thread_id(&self.verifier_chain_root_id)
            .map_err(anyhow::Error::msg)?;
        ryeos_runtime::validate_runtime_thread_id(&self.verifier_thread_id)
            .map_err(anyhow::Error::msg)?;
        Ok(())
    }
}

/// Build validated node testimony without signing or head mutation. The
/// public qualification owner below invokes the same proof before publishing.
pub async fn prove(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ProductQualificationRequest,
) -> anyhow::Result<ProductQualificationEvidence> {
    prove_with_project_context_resolver(state, context, request, None).await
}

pub async fn prove_with_project_context_resolver(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ProductQualificationRequest,
    resolver: Option<Arc<dyn QualificationProjectContextResolver>>,
) -> anyhow::Result<ProductQualificationEvidence> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    request.validate()?;
    tokio::task::spawn_blocking(move || prove_blocking(state, context, request, resolver))
        .await
        .context("product qualification proof task stopped")?
}

/// Prove and publish one immutable qualification decision. The request cannot
/// state evidence or expiry. This first lane uses a non-expiring attestation;
/// every fresh consumer must still pass the exact current-policy/verifier gate.
pub async fn qualify(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ProductQualificationRequest,
) -> anyhow::Result<ProductQualificationResponse> {
    qualify_with_project_context_resolver(state, context, request, None).await
}

pub async fn qualify_with_project_context_resolver(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ProductQualificationRequest,
    resolver: Option<Arc<dyn QualificationProjectContextResolver>>,
) -> anyhow::Result<ProductQualificationResponse> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    request.validate()?;
    tokio::task::spawn_blocking(move || qualify_blocking(state, context, request, resolver))
        .await
        .context("product qualification publication task stopped")?
}

fn prove_blocking(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ProductQualificationRequest,
    resolver: Option<Arc<dyn QualificationProjectContextResolver>>,
) -> anyhow::Result<ProductQualificationEvidence> {
    request.validate()?;
    let authority = state.state_store.pinned_state_authority()?;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    prove_unguarded(
        &state,
        &context,
        &request,
        &authority,
        limits,
        resolver.as_deref(),
    )
}

fn qualify_blocking(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ProductQualificationRequest,
    resolver: Option<Arc<dyn QualificationProjectContextResolver>>,
) -> anyhow::Result<ProductQualificationResponse> {
    request.validate()?;
    let authority = state.state_store.pinned_state_authority()?;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    let evidence = prove_unguarded(
        &state,
        &context,
        &request,
        &authority,
        limits,
        resolver.as_deref(),
    )?;
    let coordinate = QualificationCoordinate::from_evidence(&evidence)?;
    let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let attestation = evidence.sign_attestation(&signer, lillux::time::iso8601_now(), None)?;
    // Proof construction resolves current verifiers and projects evidence
    // through handler processes, so it ran without a CAS guard. Publication is
    // a separate guarded cut: re-authenticate every retained fact the
    // evidence names against current state under this one guard, then
    // publish under the same guard.
    let guard = authority.acquire_shared_guard()?;
    recheck_qualification_evidence_guarded(
        &state, &context, &request, &authority, &guard, limits, &evidence,
    )?;
    // Heavy source, capsule, result, realization and manifest checks are done
    // before admitting a writer. The permit covers only immutable publication.
    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire product qualification publication permit: {error}")
        })?;
    let published = publish_qualification_witness(
        &authority,
        &coordinate,
        &attestation,
        limits,
        &signer,
        &guard,
    )?;
    Ok(ProductQualificationResponse {
        qualification_hash: published.witness.attestation_hash,
        coordinate_id: published.witness.coordinate_id,
        idempotent: published.reused_existing,
    })
}

/// Guarded admission half of qualification publication. Under this one
/// guard it re-reads against current state:
/// - the fresh product witness and its capture coordinate;
/// - the root verifier terminal, with no successor, and its capsule;
/// - every participant child terminal, with no successor, and its capsule;
/// - the subordinate-attempt journal named by the execution proof, through
///   [`recheck_execution_proof_journal_guarded`];
/// - the complete retained verifier and participant realizations with their
///   consumer and transcript closures.
///
/// Facts the proof derived from handler projection or current signed
/// definitions are not re-derived here; they are bound into the evidence and
/// the retained facts above are the state they were derived from. A step that
/// changed any re-read fact after the proof read it refuses publication.
fn recheck_qualification_evidence_guarded(
    state: &AppState,
    context: &HandlerContext,
    request: &ProductQualificationRequest,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    evidence: &ProductQualificationEvidence,
) -> anyhow::Result<()> {
    authority.ensure_guard(guard)?;
    evidence.validate()?;
    let product = super::product_receipt::load_product_source(
        state,
        authority,
        guard,
        limits,
        &context.fingerprint,
        &request.witness_hash,
        &request.witness_source,
        super::product_receipt::ProductSourceVerification::Fresh,
    )?;
    if product.attestation_hash != evidence.product_witness_hash
        || request.witness_source != evidence.witness_source
        || product.evidence.manifest_hash != evidence.verifier.subject_manifest_hash
        || ProductCaptureCoordinate::from_evidence(&product.evidence)?
            != evidence.product_coordinate
    {
        bail!("qualification product witness changed between proof and publication");
    }
    let root = state
        .state_store
        .get_authoritative_root_thread_snapshot(&request.verifier_chain_root_id)?
        .context("qualification verifier root disappeared before publication")?;
    let (terminal, has_continuation, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_continuation_presence(
            &request.verifier_chain_root_id,
            &request.verifier_thread_id,
        )?
        .context("qualification verifier terminal disappeared before publication")?;
    authorize_verifier_terminal(
        &root,
        &terminal,
        has_continuation,
        request,
        &context.fingerprint,
    )?;
    if ryeos_state::objects::thread_snapshot::hash_snapshot(&terminal)?
        != evidence.verifier.terminal_snapshot_hash
        || terminal.admitted_launch_capsule_hash.as_deref()
            != Some(evidence.verifier.admitted_launch_capsule_hash.as_str())
    {
        bail!("qualification verifier terminal changed between proof and publication");
    }
    recheck_execution_proof_journal_guarded(
        state,
        authority,
        guard,
        &terminal,
        &evidence.verifier,
        &evidence.execution_proof,
    )?;
    ryeos_state::external_content::products::qualification_publication::verify_retained_verifier_realization(
        authority,
        evidence,
        limits,
        guard,
    )?;
    authority.ensure_guard(guard)?;
    Ok(())
}

/// Re-read, under the caller's publication guard, the journal facts an
/// execution proof names beyond the root terminal:
/// - each participant child terminal must still be the exact snapshot the
///   proof names, with no continuation, and carry the same capsule;
/// - with a subordinate attempt, the root's latest process settlement must
///   still be the exact settlement the proof names;
/// - a scoped-producer attempt row for that settlement's launch owner must
///   still be the same retired attempt with the same observation;
/// - a remote-consumer proof's verifier attempt must still be observed, and
///   its termination row must still be terminal;
/// - the remote proof's retained consumer input, the Q transport evidence it
///   locates, and that transport's credential custody must still be present,
///   with the custody released.
///
/// These are state reads only. Projection and current-definition joins stay
/// in the unguarded proof.
pub(super) fn recheck_execution_proof_journal_guarded(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    root_terminal: &ThreadSnapshot,
    verifier: &ProductQualificationVerifier,
    proof: &ryeos_state::external_content::products::qualification::ProductQualificationExecutionProof,
) -> anyhow::Result<()> {
    use ryeos_state::external_content::products::qualification::ProductQualificationSubordinateAttemptProof;
    authority.ensure_guard(guard)?;
    for participant in &proof.participants {
        let (child, continued, _) = state
            .state_store
            .get_authoritative_thread_snapshot_with_continuation_presence(
                &participant.verifier.chain_root_id,
                &participant.verifier.thread_id,
            )?
            .context("qualification participant terminal disappeared before publication")?;
        if continued
            || ryeos_state::objects::thread_snapshot::hash_snapshot(&child)?
                != participant.verifier.terminal_snapshot_hash
            || child.admitted_launch_capsule_hash.as_deref()
                != Some(participant.verifier.admitted_launch_capsule_hash.as_str())
        {
            bail!("qualification participant terminal changed between proof and publication");
        }
    }
    let Some(subordinate) = &proof.subordinate_attempt else {
        authority.ensure_guard(guard)?;
        return Ok(());
    };
    let settlement = state
        .state_store
        .latest_thread_process_settlement(&root_terminal.thread_id)?
        .context("qualification verifier settlement disappeared before publication")?;
    if Some(settlement.digest()?.as_str()) != verifier.process_settlement_witness_digest.as_deref()
    {
        bail!("qualification verifier settlement changed between proof and publication");
    }
    match subordinate {
        ProductQualificationSubordinateAttemptProof::ScopedProducer { proof } => {
            let record = state
                .state_store
                .scoped_child_attempt_for_owner(&settlement.launch_owner)?
                .context("scoped qualification attempt disappeared before publication")?;
            if record.phase != crate::runtime_db::scoped_child_attempt::ScopedChildPhase::Retired
                || record.initial.attempt_id != proof.attempt_id
                || record.observation_object_hash.as_deref()
                    != Some(proof.observation_object_hash.as_str())
            {
                bail!("scoped qualification attempt changed between proof and publication");
            }
        }
        ProductQualificationSubordinateAttemptProof::RemoteConsumer { proof } => {
            use crate::runtime_db::restored_verifier_attempt::RestoredVerifierAttemptPhase;
            use crate::runtime_db::runtime_snapshot_qualification_termination::QualificationTerminationPhase;
            let attempt = state
                .state_store
                .restored_verifier_attempt(&proof.intent.operation_id)?
                .context("remote qualification attempt disappeared before publication")?;
            let termination = state
                .state_store
                .qualification_termination_operation(&proof.termination_intent.operation_id)?
                .context("remote qualification termination disappeared before publication")?;
            if attempt.phase != RestoredVerifierAttemptPhase::Observed
                || termination.phase != QualificationTerminationPhase::Terminal
            {
                bail!("remote qualification journal changed between proof and publication");
            }
            let input_bytes = authority
                .cas_store()?
                .get_blob_bounded(
                    &proof.consumer_input_blob_hash,
                    ryeos_state::external_content::qualification_consumer_record::MAX_CONSUMER_INPUT_RECORD_BYTES as u64,
                )?
                .context("remote qualification retained input disappeared before publication")?;
            let input =
                crate::qualification_consumer_input::RetainedConsumerInput::parse(&input_bytes)?;
            // Only a Worker consumer ran a Q transport with credential
            // custody; a probe has no Worker and so none to release.
            if let crate::qualification_consumer_input::ConsumerInputRef::Worker(record) =
                input.input_ref()
            {
                let transport = state
                    .state_store
                    .qualification_historical_transport_evidence_admitted(
                        guard,
                        &record.coordinate,
                        &proof.intent.qualification_operation_id,
                        &record.purpose.owner_fingerprint,
                    )?;
                let local = state
                    .state_store
                    .qualification_local_start(&transport.placement_thread_id)?
                    .context("Q credential custody disappeared before publication")?;
                if local
                    .credential_custody
                    .as_ref()
                    .is_none_or(|custody| custody.released_at_ms.is_none())
                {
                    bail!("Q credential custody changed between proof and publication");
                }
            }
        }
    }
    authority.ensure_guard(guard)?;
    Ok(())
}

/// Construct qualification evidence without holding a CAS guard across any
/// resolution or projection. State reads run in short guarded segments; the
/// policy, current verifier and evidence projector run between them with no
/// guard, because each starts handler processes. Publication rechecks the
/// retained facts under its own guard before it banks this evidence.
fn prove_unguarded(
    state: &AppState,
    context: &HandlerContext,
    request: &ProductQualificationRequest,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    project_context_resolver: Option<&dyn QualificationProjectContextResolver>,
) -> anyhow::Result<ProductQualificationEvidence> {
    require_unguarded_resolution("product qualification proof")?;
    let product = with_state_guard(authority, |guard| {
        super::product_receipt::load_product_source(
            state,
            authority,
            guard,
            limits,
            &context.fingerprint,
            &request.witness_hash,
            &request.witness_source,
            super::product_receipt::ProductSourceVerification::Fresh,
        )
    })?;
    let relationship = product
        .evidence
        .relationships
        .select(&request.relationship_name)?
        .clone();
    relationship.validate_product_evidence(&product.evidence)?;
    let policy_ref = relationship
        .qualification
        .policy_ref
        .as_deref()
        .context("selected product relationship has no qualification policy")?;
    let policy_source = resolve_current_bundle_qualification_policy(state, policy_ref)?;
    if let Some(consumer_context) = &policy_source.policy.consumer_execution_context {
        consumer_context.validate_relationship_consumer(&relationship.consumer)?;
    }
    let root = state
        .state_store
        .get_authoritative_root_thread_snapshot(&request.verifier_chain_root_id)?
        .context("qualification verifier root does not exist")?;
    // Read the snapshot and complete successor presence at one signed head.
    // Deferred accounting may legitimately follow a terminal or continuation.
    let (terminal, has_continuation, _current_chain_head_hash) = state
        .state_store
        .get_authoritative_thread_snapshot_with_continuation_presence(
            &request.verifier_chain_root_id,
            &request.verifier_thread_id,
        )?
        .context("qualification verifier terminal does not exist")?;
    authorize_verifier_terminal(
        &root,
        &terminal,
        has_continuation,
        request,
        &context.fingerprint,
    )?;
    let capsule_hash = terminal
        .admitted_launch_capsule_hash
        .as_deref()
        .expect("authorized verifier terminal has a capsule");
    let (capsule, realization) = with_state_guard(authority, |_guard| {
        let cas = authority.cas_store()?;
        let capsule = ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(
            ryeos_state::object_closure::load_exact_capsule_object_with_cas(&cas, capsule_hash)?,
        )?;
        let realization = capsule.verify_retained_execution_realization(
            &cas,
            &authority.large_object_store()?,
            authority.trust_store(),
        )?;
        Ok((capsule, realization))
    })?;
    let sealed = crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
        &capsule,
    )?;
    // A completed Tool is not, by itself, a product-qualification verifier.
    // Only the dedicated operator launch may attach this retained purpose;
    // the planning row binds its caller-retained launch coordinate to the
    // exact root that produced the terminal being considered here.
    let purpose = sealed
        .qualification_purpose()
        .context("qualification verifier has no admitted launch purpose")?;
    let (product_witness_hash, witness_source, relationship_name) =
        purpose.subject.captured_product()?;
    let planning = state
        .state_store
        .launch_planning_record_for_owner(&purpose.launch_id, &context.fingerprint)?
        .context("qualification verifier has no owner-bound launch reservation")?;
    if planning.state != "bound"
        || planning.reserved_thread_id != root.thread_id
        || planning.bound_thread_id.as_deref() != Some(root.thread_id.as_str())
        || purpose.owner_fingerprint != context.fingerprint
        || product_witness_hash != product.attestation_hash
        || witness_source != &request.witness_source
        || relationship_name != request.relationship_name
        || purpose.policy_source != policy_source
        || purpose.subject_declaration_id != policy_source.policy.subject_declaration_id
        || purpose.subject_manifest_hash != product.evidence.manifest_hash
        || purpose.required_claims != relationship.qualification.required_claims
    {
        bail!("qualification verifier purpose differs from its accepted product launch");
    }
    if let Some(content) = &purpose.consumer_content {
        with_state_guard(authority, |guard| {
            require_retained_consumer_content_closure(authority, guard, limits, content)
        })?;
        // Applied Q/native/provider facts are corroborated below from the
        // exact projected remote proof and its retained authenticated input.
    }
    let admitted_resolution = sealed.admitted_effective_resolution()?;
    require_reproducible_current_verifier_lane(&admitted_resolution.composed.derived, true)?;
    let (root_selectors, verifier_root_selections) = retained_verifier_root_selections(
        sealed.product_selections(),
        admitted_resolution,
        &policy_source.policy.subject_declaration_id,
    )?;
    if !root_selectors.is_empty() {
        with_state_guard(authority, |guard| {
            super::product_composition::verify_recovered_selections_guarded(
                state,
                authority,
                guard,
                limits,
                admitted_resolution,
                sealed.resolution_subject_authority(),
                &context.fingerprint,
                &root_selectors,
            )
        })?;
    }
    let current_verifier = resolve_current_bundle_verifier_identity_against_admitted(
        state,
        authority,
        context,
        &policy_source.policy.verifier_ref,
        &policy_source.policy.verifier_parameters,
        CurrentVerifierContext {
            content: CurrentVerifierContent::Root(verifier_root_selections.as_ref()),
            logical_project_root: ProductQualificationVerifier::project_root_from_closure(
                &capsule.execution_closure,
            )?
            .as_deref(),
            binding_subject_authority: Some(sealed.resolution_subject_authority()),
            sealed_request: Some(&sealed),
            verified_thread_id: Some(root.thread_id.as_str()),
            project_context_resolver,
            pinned_admission: None,
        },
        Some(admitted_resolution),
    )?;
    // A direct Tool's executable source is a first-class admitted closure.
    // Validate it against the Engine reconstructed from the verifier's exact
    // sealed project snapshot, not the node's base Engine. The capsule hash
    // alone is not permission to trust missing or contradictory source objects.
    let _retained_source = crate::source_closure_admission::recover_source_closure(
        state,
        current_verifier.request_engine.as_ref(),
        admitted_resolution,
    )?;
    let admitted_parameters_digest = sealed.admitted_parameters_digest()?;
    let launch_authority_digest = capsule.launch_authority_digest()?;
    let artifact_identity_digest = capsule.launch_authority().artifact_identity_digest()?;
    let effective_definition_digest = sealed.effective_definition_digest().as_str();
    require_verifier_consistency("terminal.item_ref", terminal.item_ref == sealed.item_ref())?;
    require_verifier_consistency(
        "terminal.project_authority",
        terminal.project_authority == capsule.project_authority,
    )?;
    require_verifier_consistency(
        "policy.verifier_ref",
        sealed.item_ref() == policy_source.policy.verifier_ref,
    )?;
    require_verifier_consistency(
        "current.effective_definition_digest",
        effective_definition_digest == current_verifier.effective_definition_digest,
    )?;
    require_verifier_consistency(
        "launch_purpose.realized_definition_digest",
        purpose.verifier_realized_definition_digest == current_verifier.effective_definition_digest,
    )?;
    require_verifier_consistency(
        "policy.admitted_parameters_digest",
        admitted_parameters_digest == policy_source.policy.admitted_parameters_digest()?,
    )?;
    require_verifier_consistency(
        "realization.effective_definition_digest",
        realization.effective_definition_digest == effective_definition_digest,
    )?;
    require_verifier_consistency(
        "realization.launch_authority_digest",
        realization.launch_authority_digest == launch_authority_digest,
    )?;
    require_verifier_consistency(
        "realization.artifact_identity_digest",
        realization.artifact_identity_digest == artifact_identity_digest,
    )?;
    require_current_verifier_artifact(&capsule, &current_verifier, &terminal.thread_id)?;
    require_verifier_consistency(
        "realization.content_hash",
        realization.content_hash()? == capsule.execution_realization_hash,
    )?;
    let realization_set = capsule
        .external_realization_set()?
        .context("qualification verifier admitted no external-content realizations")?;
    require_exact_pinned_subject(
        &realization_set,
        &policy_source.policy.subject_declaration_id,
        product.evidence.manifest_hash.as_str(),
        product.evidence.declaration.shape,
        product.evidence.entry_count,
        product.evidence.total_bytes,
    )?;

    let (projected_result, execution_proof, process_settlement) = execution_evidence::prove(
        state,
        authority,
        limits,
        context,
        &terminal,
        &capsule,
        admitted_resolution,
        &current_verifier,
        &purpose.execution_view()?,
        project_context_resolver,
    )?;
    let result = ProductQualificationResult::from_value(&projected_result)?;
    result.validate_claims_for(
        &policy_source.policy,
        &relationship.qualification.required_claims,
    )?;
    let result_digest = result.digest()?;
    let qualification_worker_transcript_manifest_hash = purpose
        .consumer_content
        .as_ref()
        .map(|_| result.q_transcript_manifest_hash().map(str::to_owned))
        .transpose()?;
    let subject_declaration_id = policy_source.policy.subject_declaration_id.clone();
    let product_coordinate = ProductCaptureCoordinate::from_evidence(&product.evidence)?;
    let product_witness_hash = product.attestation_hash;
    let subject_manifest_hash = product.evidence.manifest_hash;
    let verifier_origin_holding = verifier_origin_holding(
        &capsule,
        process_settlement.as_ref().map(|(_, authority)| *authority),
        policy_source.policy.minimum_verifier_process_settlement,
    )?;
    let worker_origin_holding = purpose
        .consumer_content
        .as_ref()
        .map(|content| worker_origin_holding(state, content, &execution_proof))
        .transpose()?;
    let evidence = ProductQualificationEvidence {
        schema: PRODUCT_QUALIFICATION_EVIDENCE_SCHEMA.to_owned(),
        product_witness_hash,
        witness_source: request.witness_source.clone(),
        product_coordinate,
        policy_source,
        origin_holdings: ProductQualificationOriginHoldings {
            verifier: verifier_origin_holding,
            worker: worker_origin_holding,
        },
        consumer_content: purpose.consumer_content.clone(),
        qualification_worker_transcript_manifest_hash,
        verifier_root_selections,
        execution_proof,
        verifier: ProductQualificationVerifier {
            chain_root_id: request.verifier_chain_root_id.clone(),
            thread_id: request.verifier_thread_id.clone(),
            admitted_launch_capsule_hash: capsule_hash.to_owned(),
            canonical_ref: sealed.item_ref().to_owned(),
            effective_definition_digest: effective_definition_digest.to_owned(),
            exact_program_hash: capsule.exact_program_hash.clone(),
            admitted_parameters_digest,
            launch_authority_digest,
            execution_realization_hash: capsule.execution_realization_hash.clone(),
            artifact_identity: capsule.artifact_identity.clone(),
            admitted_project_root: ProductQualificationVerifier::project_root_from_closure(
                &capsule.execution_closure,
            )?,
            substrate_identity_hash: realization.substrate_identity_hash,
            subject_declaration_id,
            subject_manifest_hash,
            terminal_snapshot_hash: ryeos_state::objects::thread_snapshot::hash_snapshot(
                &terminal,
            )?,
            process_settlement_witness_digest: process_settlement
                .as_ref()
                .map(|(digest, _)| digest.clone()),
            process_settlement_authority: process_settlement.map(|(_, authority)| authority),
            result_digest,
        },
        result,
    };
    evidence.validate_current_policy(
        &evidence.policy_source,
        &current_verifier.effective_definition_digest,
        &relationship.qualification.required_claims,
    )?;
    Ok(evidence)
}

/// The holding the origin ran a direct verifier under, read from its retained
/// capsule: the protocol it executed through, the filesystem authority its
/// plan was admitted under, and the settlement the node observed. A policy
/// naming no minimum settlement holds the verifier to the retained protocol's
/// declared root settlement instead, so that protocol must declare one.
fn verifier_origin_holding(
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    observed: Option<VerifierProcessSettlementAuthority>,
    policy_minimum: Option<VerifierProcessSettlementAuthority>,
) -> anyhow::Result<OriginHolding> {
    let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
        protocol_ref,
        protocol_content_hash,
        ..
    } = &capsule.artifact_identity
    else {
        bail!("qualification origin holdings are recorded for direct verifiers only");
    };
    let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
        execution_plan,
        protocol_descriptor_document,
        ..
    } = &capsule.execution_closure
    else {
        bail!("qualification verifier has no retained direct closure");
    };
    let settlement =
        observed.context("direct qualification verifier has no observed settlement")?;
    let body = lillux::signature::strip_signature_lines(protocol_descriptor_document);
    if lillux::signature::content_hash(&body) != *protocol_content_hash {
        bail!("qualification verifier retained protocol differs from its admitted identity");
    }
    let descriptor: ryeos_engine::protocols::ProtocolDescriptor = serde_yaml::from_str(&body)
        .context("decode qualification verifier retained protocol descriptor")?;
    if policy_minimum.is_none() {
        let holding = descriptor
            .holding
            .as_ref()
            .context("qualification verifier protocol declares no holding")?;
        if !settlement.satisfies(holding.root_settlement) {
            bail!("qualification verifier settlement is weaker than its protocol's holding");
        }
    }
    let plan: ryeos_engine::contracts::ExecutionPlan =
        serde_json::from_value(execution_plan.clone())
            .context("decode qualification verifier retained plan")?;
    let filesystem_authority = serde_json::to_value(plan.filesystem_authority_ceiling)?
        .as_str()
        .context("filesystem authority ceiling is not a name")?
        .to_owned();
    Ok(OriginHolding {
        execution_protocol: protocol_ref.clone(),
        filesystem_authority,
        process_settlement_authority: settlement,
    })
}

/// The holding the origin ran the consumer Worker under, read from the Q
/// Worker's retained, death-settled process row: the protocol the node selected
/// at launch and its holding's filesystem authority were recorded at attachment,
/// and the settlement follows from how the process was held. The retained
/// protocol must be one the Worker admits; a row naming any other is refused.
fn worker_origin_holding(
    state: &AppState,
    content: &ProductQualificationConsumerContentIdentity,
    proof: &ryeos_state::external_content::products::qualification::ProductQualificationExecutionProof,
) -> anyhow::Result<OriginHolding> {
    use ryeos_external_execution_contract::restored_runtime_measurement::RemoteVerificationPurpose;
    use ryeos_state::external_content::products::qualification::ProductQualificationSubordinateAttemptProof;

    let Some(ProductQualificationSubordinateAttemptProof::RemoteConsumer { proof: remote }) =
        &proof.subordinate_attempt
    else {
        bail!("consumer qualification has no remote consumer attempt to join its Worker");
    };
    let RemoteVerificationPurpose::ConsumerRuntime { coordinate, .. } = &remote.intent.purpose
    else {
        bail!("consumer qualification attempt has no consumer coordinate");
    };
    let placement =
        ryeos_state::external_execution::qualification_session::qualification_candidate_placement_key(
            coordinate,
            &remote.intent.qualification_operation_id,
        )?;
    let row = state
        .state_store
        .qualification_worker_process(&placement)?
        .context("consumer qualification has no retained Worker process")?;
    if row.phase != crate::runtime_db::external_execution::QualificationWorkerProcessPhase::Terminal
    {
        bail!("consumer qualification Worker process is not death-settled");
    }
    let admitted = state.engine.with_checked_bundle_generation(|generation| {
        let resolution = resolve_consumer_definition_in_generation(
            generation,
            &content.definitions.worker.canonical_ref,
            "worker",
        )?;
        let Some(ryeos_engine::kind_registry::TerminatorDecl::Subprocess { protocol }) = state
            .engine
            .kinds
            .get("worker")
            .and_then(|schema| schema.execution.as_ref())
            .and_then(|execution| execution.terminator.as_ref())
        else {
            bail!("consumer Worker has no subprocess protocol declaration");
        };
        protocol
            .candidates(&resolution.composed.composed)
            .map_err(anyhow::Error::msg)
    })?;
    if !admitted
        .iter()
        .any(|candidate| candidate == row.selected_holding.protocol_ref())
    {
        bail!(
            "consumer qualification Worker ran under {}, which its definition does not admit",
            row.selected_holding.protocol_ref()
        );
    }
    // A held scope retained by the PID-namespace init is graded as contained
    // settlement; any other retained scope is a cgroup scope; a Worker held
    // only by its process group proved only that the group is absent.
    let settlement = match row.process_identity.process_scope.as_ref() {
        None => VerifierProcessSettlementAuthority::TrustedProcessGroupAbsent,
        Some(scope) if scope.is_pid_namespace_init() => {
            VerifierProcessSettlementAuthority::ContainmentEmpty
        }
        Some(_) => VerifierProcessSettlementAuthority::ScopeEmpty,
    };
    Ok(OriginHolding {
        execution_protocol: row.selected_holding.protocol_ref().to_owned(),
        filesystem_authority: row.selected_holding.filesystem_authority().to_owned(),
        process_settlement_authority: settlement,
    })
}

pub(in crate::external_content) fn require_retained_consumer_content_closure(
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    content: &ProductQualificationConsumerContentIdentity,
) -> anyhow::Result<()> {
    authority.ensure_guard(guard)?;
    let roots = std::iter::once(content.worker_source.binding_hash.clone()).chain(
        content
            .worker_literals
            .iter()
            .chain(content.environment_realizations.iter())
            .chain(std::iter::once(&content.runtime_realization))
            .map(|realized| realized.manifest_hash.clone()),
    );
    let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        &authority.cas_store()?,
        roots,
        limits,
    )?;
    if !closure.is_complete() {
        bail!("qualification consumer retained source/content closure is incomplete");
    }
    Ok(())
}

fn authorize_verifier_terminal(
    root: &ThreadSnapshot,
    terminal: &ThreadSnapshot,
    has_continuation: bool,
    request: &ProductQualificationRequest,
    operator: &str,
) -> anyhow::Result<()> {
    authorize_qualification_terminal(
        root,
        terminal,
        has_continuation,
        &request.verifier_chain_root_id,
        &request.verifier_thread_id,
        operator,
    )
}

fn authorize_qualification_terminal(
    root: &ThreadSnapshot,
    terminal: &ThreadSnapshot,
    has_continuation: bool,
    chain_root_id: &str,
    thread_id: &str,
    operator: &str,
) -> anyhow::Result<()> {
    if root.thread_id != chain_root_id
        || root.chain_root_id != chain_root_id
        || root.requested_by.as_deref() != Some(operator)
        || terminal.chain_root_id != chain_root_id
        || terminal.thread_id != thread_id
        || terminal.requested_by.as_deref() != Some(operator)
    {
        bail!("qualification verifier is not owned at the requested coordinate");
    }
    if terminal.status != ThreadStatus::Completed
        || terminal.error.is_some()
        || terminal.finished_at.is_none()
        || terminal.admitted_launch_capsule_hash.is_none()
        || terminal.result.is_none()
    {
        bail!("qualification verifier has no successful typed terminal authority");
    }
    if has_continuation {
        bail!("qualification verifier terminal has a continuation successor");
    }
    Ok(())
}

fn retained_verifier_root_selections(
    inputs: &[ProductSelectionInput],
    admitted_resolution: &ResolutionOutput,
    subject_declaration_id: &str,
) -> anyhow::Result<(
    Vec<ProductSelection>,
    Option<ResolvedExternalProductSelections>,
)> {
    let retained = resolved_external_product_selections(admitted_resolution)?;
    match_retained_verifier_root_selections(inputs, retained, subject_declaration_id)
}

fn match_retained_verifier_root_selections(
    inputs: &[ProductSelectionInput],
    retained: Option<ResolvedExternalProductSelections>,
    subject_declaration_id: &str,
) -> anyhow::Result<(
    Vec<ProductSelection>,
    Option<ResolvedExternalProductSelections>,
)> {
    ryeos_state::external_content::products::composition::validate_product_selection_inputs(
        inputs,
    )?;
    let mut selectors = Vec::with_capacity(inputs.len());
    for input in inputs {
        match &input.target {
            ProductSelectionTarget::Root {} => selectors.push(input.selection.clone()),
            ProductSelectionTarget::ContentDependency { .. }
            | ProductSelectionTarget::ExecutionDependency { .. }
            | ProductSelectionTarget::WorkloadExecution { .. } => bail!(
                "qualification verifier uses a prepared content-dependency product selection, whose current authority is unsupported"
            ),
        }
    }
    match (selectors.is_empty(), retained) {
        (true, None) => Ok((selectors, None)),
        (true, Some(_)) => bail!(
            "qualification verifier retained product selections without sealed root selectors"
        ),
        (false, None) => bail!(
            "qualification verifier sealed root selectors without admitted product selections"
        ),
        (false, Some(retained)) => {
            if retained.len() != selectors.len() {
                bail!("qualification verifier root selection count changed after admission");
            }
            for selector in &selectors {
                let selected = retained
                    .get(&selector.declaration_id)
                    .context("qualification verifier lost a sealed root selection")?;
                if selected.witness_hash != selector.witness_hash
                    || selected.witness_source != selector.witness_source
                    || selected
                        .qualification
                        .as_ref()
                        .map(|proof| &proof.attestation_hash)
                        != selector.qualification_hash.as_ref()
                    || (selector.declaration_id == subject_declaration_id
                        && (selector.qualification_hash.is_some()
                            || selected.qualification.is_some()
                            || selected.relationship.qualification.policy_ref.is_some()))
                {
                    bail!(
                        "qualification verifier root subject must be the exact unqualified sealed product selection"
                    );
                }
            }
            Ok((selectors, Some(retained)))
        }
    }
}

fn require_exact_pinned_subject(
    realizations: &ExternalContentRealizationSet,
    declaration_id: &str,
    manifest_hash: &str,
    shape: ProductShape,
    entry_count: usize,
    total_bytes: u64,
) -> anyhow::Result<()> {
    realizations.validate()?;
    let mut matching = realizations
        .iter()
        .filter(|realization| realization.id == declaration_id);
    let subject = matching
        .next()
        .context("qualification verifier did not admit the policy subject declaration")?;
    if matching.next().is_some() {
        bail!("qualification verifier admitted the subject declaration more than once");
    }
    let kind = match shape {
        ProductShape::File => ExternalContentKind::File,
        ProductShape::Tree => ExternalContentKind::Tree,
    };
    if subject.mode != ExternalContentMode::Pinned
        || subject.manifest_hash != manifest_hash
        || subject.kind != kind
        || subject.entry_count != entry_count
        || subject.total_bytes != total_bytes
    {
        bail!("qualification verifier did not admit the exact fixed-pin product subject");
    }
    Ok(())
}

/// Existing verifier identity owner, reused by the activated-content source
/// adapter. No product witness or selection is synthesized for a fixed pin.
/// This returns definition coordinates only; accepted-root admission must
/// independently compare them and seal the complete qualification purpose.
pub(crate) fn resolve_content_fixed_pin_verifier(
    state: &AppState,
    context: &HandlerContext,
    policy: &ProductQualificationPolicySource,
    subject: &ryeos_state::external_content::qualification_subject::ContentQualificationSubject,
) -> anyhow::Result<(String, String)> {
    policy.validate()?;
    subject.validate()?;
    // Resolution starts handler processes, so no guard is held across it.
    // Only definition digests and the realization set leave this function;
    // accepted-root admission re-derives and seals them under its own cut.
    let authority = state.state_store.pinned_state_authority()?;
    let current = resolve_current_bundle_verifier_identity_against_admitted(
        state,
        &authority,
        context,
        &policy.policy.verifier_ref,
        &policy.policy.verifier_parameters,
        CurrentVerifierContext {
            content: CurrentVerifierContent::Root(None),
            logical_project_root: None,
            binding_subject_authority: None,
            sealed_request: None,
            verified_thread_id: None,
            project_context_resolver: None,
            pinned_admission: None,
        },
        None,
    )?;
    subject.verify_verifier_realizations(
        &current.realizations,
        &policy.policy.subject_declaration_id,
    )?;
    Ok((
        current.admitted_definition_digest,
        current.effective_definition_digest,
    ))
}

/// Resolve the current signed policy in the deliberately narrow projectless
/// Bundle lane. Project Config policy needs an exact retained context owner and
/// is refused here rather than falling back to live source.
pub(super) fn resolve_current_bundle_qualification_policy(
    state: &AppState,
    policy_ref: &str,
) -> anyhow::Result<ProductQualificationPolicySource> {
    state.engine.with_checked_bundle_generation(|generation| {
        resolve_current_bundle_qualification_policy_in_generation(generation, policy_ref)
    })
}

pub(crate) fn resolve_current_bundle_qualification_policy_in_generation(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    policy_ref: &str,
) -> anyhow::Result<ProductQualificationPolicySource> {
    let resolution = resolve_consumer_definition_in_generation(generation, policy_ref, "config")?;
    let policy = ryeos_state::external_content::products::qualification::ProductQualificationPolicy::from_value(
        resolution
            .composed
            .composed
            .get(QUALIFICATION_POLICY_FIELD)
            .context("qualification Config has no product_qualification_policy")?,
    )?;
    let source = ProductQualificationPolicySource {
        canonical_ref: resolution.root.resolved_ref.clone(),
        raw_content_digest: resolution.root.raw_content_digest.clone(),
        effective_definition_digest: resolution
            .effective_definition_digest()?
            .as_str()
            .to_owned(),
        publisher_fingerprint: resolution
            .root
            .signer_fingerprint
            .clone()
            .context("trusted qualification policy has no publisher")?,
        policy,
    };
    source.validate()?;
    Ok(source)
}

/// Read the three signed consumer definitions under one checked Bundle
/// generation. This is definition identity only; Worker D0 must be derived
/// after source admission and before product selection. Neither that source
/// closure nor runtime behavior is proved here.
pub(super) fn resolve_current_bundle_consumer_definitions(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
) -> anyhow::Result<Option<ProductQualificationConsumerDefinitionIdentity>> {
    let Some(context) = &policy_source.policy.consumer_execution_context else {
        return Ok(None);
    };
    context.validate_relationship_consumer(&relationship.consumer)?;
    resolve_current_signed_bundle_consumer_definitions(state, policy_source)
}

/// Shared signed-definition admission for consumer probes. Captured-product
/// callers separately validate their relationship; activated-content callers
/// must separately authenticate their activation and consuming allowance.
/// Neither authority may be synthesized merely to reuse this definition join.
/// This returns identities only, never permission to launch or qualify.
pub(super) fn resolve_current_signed_bundle_consumer_definitions(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
) -> anyhow::Result<Option<ProductQualificationConsumerDefinitionIdentity>> {
    let Some(context) = &policy_source.policy.consumer_execution_context else {
        return Ok(None);
    };
    state.engine.with_checked_bundle_generation(|generation| {
        let current_policy = resolve_current_bundle_qualification_policy_in_generation(
            generation,
            &policy_source.canonical_ref,
        )?;
        if current_policy != *policy_source {
            bail!("qualification consumer policy changed during definition admission");
        }
        let worker =
            resolve_consumer_definition_in_generation(generation, &context.worker_ref, "worker")?;
        let environment = resolve_consumer_definition_in_generation(
            generation,
            &context.environment_ref,
            "config",
        )?;
        let worker_execution = resolve_consumer_definition_in_generation(
            generation,
            &context.worker_execution_ref,
            "worker_execution",
        )?;
        let definitions = ProductQualificationConsumerDefinitionIdentity {
            bundle_generation_identity: generation.request_engine_generation_identity().into(),
            worker: consumer_definition_identity(&worker)?,
            environment: consumer_definition_identity(&environment)?,
            worker_execution: consumer_definition_identity(&worker_execution)?,
        };
        definitions.validate_for(context)?;
        Ok(Some(definitions))
    })
}

/// Admit the exact signed consumer Worker source against the policy's
/// same-generation definition coordinates. This binds the source-derived D0
/// but deliberately does not attest the environment, product or runtime.
/// Component tests use this standalone path; production stages the full closure.
#[cfg(test)]
pub(super) fn admit_current_bundle_consumer_worker(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
) -> anyhow::Result<
    Option<(
        ProductQualificationConsumerDefinitionIdentity,
        crate::source_closure_admission::AdmittedBundleStructuredWorkerProfile,
    )>,
> {
    let Some(definitions) =
        resolve_current_bundle_consumer_definitions(state, policy_source, relationship)?
    else {
        return Ok(None);
    };
    let prepared = crate::source_closure_admission::prepare_bundle_structured_worker_profile(
        state,
        &definitions.worker.canonical_ref,
    )?;
    let worker = prepared.admitted();
    require_consumer_worker_matches_definitions(&definitions, worker)?;
    Ok(Some((definitions, prepared.publish()?)))
}

fn require_consumer_worker_matches_definitions(
    definitions: &ProductQualificationConsumerDefinitionIdentity,
    worker: &crate::source_closure_admission::AdmittedBundleStructuredWorkerProfile,
) -> anyhow::Result<()> {
    if definitions.bundle_generation_identity != worker.bundle_generation_identity
        || definitions.worker.raw_content_digest != worker.raw_content_digest
        || definitions.worker.publisher_fingerprint != worker.publisher_fingerprint
        || definitions.worker.effective_definition_digest
            != worker.signed_effective_definition_digest
    {
        bail!("qualification consumer Worker source differs from signed definitions");
    }
    Ok(())
}

/// Signed environment intent from the same consumer-definition generation.
/// These are declarations, not captured/verified realizations or applied
/// process settings. The admission owner must still resolve exact content.
pub(super) struct CurrentBundleConsumerEnvironmentDefinition {
    pub definitions: ProductQualificationConsumerDefinitionIdentity,
    pub declarations: Vec<ryeos_engine::external_content::ExternalContentDeclaration>,
    pub executable_search: Vec<ExecutableSearchPathEntry>,
    pub process_environment: BTreeMap<String, SessionProcessEnvironmentValue>,
}

/// Exact admitted environment content. This still says nothing about guest
/// delivery or the verifier's observed process environment.
pub(super) struct AdmittedBundleConsumerEnvironment {
    pub definition: CurrentBundleConsumerEnvironmentDefinition,
    pub realizations: ExternalContentRealizationSet,
    pub realized_effective_definition_digest: String,
}

/// Standalone stage for component tests; production stages Worker and environment
/// together.
#[cfg(test)]
pub(super) struct PreparedBundleConsumerEnvironment {
    admitted: AdmittedBundleConsumerEnvironment,
    /// Keep the staged CAS roots alive while the test inspects admitted content.
    _publication: Option<ryeos_state::PendingCasPublication>,
}

/// Proof inputs for a direct verifier, not a runnable Worker. The source and
/// literal content share one staged CAS publication; the selected product
/// remains unselected, so ordinary Worker admission is still impossible here.
/// This preparatory value has no publication method: the future launch owner
/// must retain the complete stage under its exact verifier purpose before use.
pub(super) struct PreparedBundleConsumerWorkerLiterals {
    pub definitions: ProductQualificationConsumerDefinitionIdentity,
    pub declaration_authority: ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority,
    pub source: crate::source_closure_admission::AdmittedBundleStructuredWorkerProfile,
    pub literal_realizations: ExternalContentRealizationSet,
    runtime_realization: Option<ryeos_state::objects::ExternalContentRealization>,
    runtime_slot: Option<ryeos_state::external_content::products::composition::ExternalProductSlotDeclaration>,
    publication: Option<ryeos_state::PendingCasPublication>,
}

/// The independently admitted content half of a direct consumer probe.
/// One pending stage protects source, Worker literals and environment bytes;
/// no product selection or qualification claim is created by this value.
pub(super) struct PreparedBundleConsumerContentInputs {
    pub definitions: ProductQualificationConsumerDefinitionIdentity,
    pub declaration_authority: ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority,
    pub policy_source: ProductQualificationPolicySource,
    pub worker_source: crate::source_closure_admission::AdmittedBundleStructuredWorkerProfile,
    pub worker_literals: ExternalContentRealizationSet,
    runtime_realization: Option<ryeos_state::objects::ExternalContentRealization>,
    runtime_slot: Option<ryeos_state::external_content::products::composition::ExternalProductSlotDeclaration>,
    pub environment: AdmittedBundleConsumerEnvironment,
    runtime_member: Option<ProductQualificationConsumerRuntimeMemberIdentity>,
    publication: Option<ryeos_state::PendingCasPublication>,
}

/// The admitted halves of one consumer use: the Worker source and literals,
/// the runtime product, and the environment content with its process settings.
pub(super) struct AdmittedUseInputs<'a> {
    pub requirement: &'a ryeos_state::external_execution::admission::ExternalCandidateRequirement,
    pub profile: &'a ryeos_state::objects::AdmittedStructuredSessionProfile,
    pub source: &'a ryeos_state::objects::EffectiveSourceClosureProjection,
    pub worker_literals: &'a ExternalContentRealizationSet,
    pub runtime: ryeos_state::objects::ExternalContentRealization,
    pub environment: &'a ExternalContentRealizationSet,
    pub executable_search: &'a [ExecutableSearchPathEntry],
    pub process_environment: &'a BTreeMap<String, SessionProcessEnvironmentValue>,
}

impl AdmittedUseInputs<'_> {
    /// Join the Worker's own literals, the runtime product and the environment
    /// realizations into the one set the admitted use digests, refusing an
    /// environment identity that contradicts a literal. Applied parity against
    /// signed verifier parameters remains the caller's separate check.
    pub(super) fn derive(
        self,
    ) -> anyhow::Result<ryeos_state::external_execution::admission::ExternalCandidateQualificationUse>
    {
        let mut entries: Vec<_> = self.worker_literals.iter().cloned().collect();
        entries.push(self.runtime);
        for inherited in self.environment.iter() {
            match entries.iter().find(|entry| entry.id == inherited.id) {
                Some(entry) if entry == inherited => {}
                Some(_) => bail!("consumer literal conflicts with inherited environment identity"),
                None => entries.push(inherited.clone()),
            }
        }
        let realizations = ExternalContentRealizationSet::new(entries)?;
        ryeos_state::external_execution::admission::ExternalCandidateQualificationUse::from_admitted_inputs(
            self.requirement,
            self.profile,
            self.source,
            &realizations,
            self.executable_search,
            self.process_environment,
        )
    }
}

/// Load the runtime product's exact manifest and return its executable-member
/// digest, entry count and byte total. The member must be the recipe's file.
pub(super) fn load_runtime_manifest_identity(
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    subject_manifest_hash: &str,
    executable_relative_path: &str,
) -> anyhow::Result<(String, usize, u64)> {
    let manifest = with_state_guard(authority, |_guard| {
        ryeos_state::object_closure::load_exact_cas_object_with_cas(
            &authority.cas_store()?,
            subject_manifest_hash,
            limits
                .max_object_bytes
                .min(ryeos_state::objects::MAX_LARGE_CONTENT_MANIFEST_BYTES as u64),
        )
    })?;
    let executable_hash = exact_runtime_member_hash(&manifest, executable_relative_path)?;
    let (entry_count, total_bytes) = match manifest.get("kind").and_then(serde_json::Value::as_str)
    {
        Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
            let manifest =
                ryeos_state::objects::ExternalContentManifestObject::from_value(&manifest)?;
            (manifest.entry_count, manifest.total_bytes)
        }
        Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
            let manifest =
                ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&manifest)?;
            (manifest.entry_count, manifest.total_bytes)
        }
        _ => bail!("consumer runtime has no supported exact manifest"),
    };
    Ok((executable_hash, entry_count, total_bytes))
}

/// One content entry of a retained product manifest, as the consumer archive
/// inventory lists it beneath the product root.
pub(super) struct ProductArchiveMember {
    pub path: String,
    pub kind: ryeos_state::objects::ExternalContentManifestEntryKind,
    pub size: u64,
    pub target: Option<String>,
}

/// The exact content entries of one retained product manifest, and the length
/// of the canonical manifest record the archive ships beside the product.
pub(super) fn load_product_archive_members(
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    manifest_hash: &str,
) -> anyhow::Result<(Vec<ProductArchiveMember>, u64)> {
    let manifest = with_state_guard(authority, |_guard| {
        ryeos_state::object_closure::load_exact_cas_object_with_cas(
            &authority.cas_store()?,
            manifest_hash,
            limits
                .max_object_bytes
                .min(ryeos_state::objects::MAX_LARGE_CONTENT_MANIFEST_BYTES as u64),
        )
    })?;
    let record_bytes = u64::try_from(lillux::canonical_json(&manifest)?.len())?;
    let members = match manifest.get("kind").and_then(serde_json::Value::as_str) {
        Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
            ryeos_state::objects::ExternalContentManifestObject::from_value(&manifest)?
                .entries
                .into_iter()
                .map(|entry| ProductArchiveMember {
                    path: entry.path,
                    kind: entry.kind,
                    size: entry.size.unwrap_or(0),
                    target: entry.target,
                })
                .collect()
        }
        Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
            ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&manifest)?
                .entries
                .into_iter()
                .map(|entry| ProductArchiveMember {
                    path: entry.path,
                    kind: entry.kind,
                    size: entry.size.unwrap_or(0),
                    target: entry.target,
                })
                .collect()
        }
        _ => bail!("consumer product has no supported exact manifest"),
    };
    Ok((members, record_bytes))
}

/// Realize the signed runtime product slot against its exact manifest.
pub(super) fn realize_runtime_slot(
    slot: &ryeos_state::external_content::products::composition::ExternalProductSlotDeclaration,
    subject_manifest_hash: &str,
    entry_count: usize,
    total_bytes: u64,
) -> ryeos_state::objects::ExternalContentRealization {
    ryeos_state::objects::ExternalContentRealization {
        id: slot.id.clone(),
        kind: slot.kind,
        mode: ExternalContentMode::Pinned,
        manifest_hash: subject_manifest_hash.to_owned(),
        entry_count,
        total_bytes,
        mount_root: slot.mount_root,
        mount: slot.mount.clone(),
    }
}

impl PreparedBundleConsumerContentInputs {
    /// The signed runtime product slot a captured-product consumer selected.
    pub(super) fn runtime_slot(
        &self,
    ) -> Option<&ryeos_state::external_content::products::composition::ExternalProductSlotDeclaration>
    {
        self.runtime_slot.as_ref()
    }

    pub(in crate::external_content) fn publication_mut(
        &mut self,
    ) -> anyhow::Result<&mut ryeos_state::PendingCasPublication> {
        self.publication
            .as_mut()
            .context("consumer content has no staged CAS publication")
    }

    /// Derive the use coordinate from admitted inputs, never from the signed
    /// verifier parameter that it must match. Applied parity remains separate.
    fn require_activated_qualification_use(&self) -> anyhow::Result<()> {
        use ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority;
        let requirement = self
            .worker_source
            .profile
            .external_candidate_requirement()?
            .context("consumer has no external candidate requirement")?;
        if requirement.runtime_authority != ExternalCandidateRuntimeAuthority::ActivatedContent {
            bail!("activated qualification use selects product authority");
        }
        self.qualification_use()?
            .context("consumer has no external candidate use")?
            .require_qualified_use(&self.policy_source.policy.verifier_parameters)
    }

    fn qualification_use(
        &self,
    ) -> anyhow::Result<
        Option<ryeos_state::external_execution::admission::ExternalCandidateQualificationUse>,
    > {
        let Some(requirement) = self
            .worker_source
            .profile
            .external_candidate_requirement()?
        else {
            return Ok(None);
        };
        let context = AdmittedUseInputs {
            requirement: &requirement,
            profile: &self.worker_source.profile,
            source: &self.worker_source.source,
            worker_literals: &self.worker_literals,
            runtime: self
                .runtime_realization
                .clone()
                .context("consumer use has no authenticated runtime realization")?,
            environment: &self.environment.realizations,
            executable_search: &self.environment.definition.executable_search,
            process_environment: &self.environment.definition.process_environment,
        }
        .derive()?;
        context.require_qualified_use(&self.policy_source.policy.verifier_parameters)?;
        Ok(Some(context))
    }

    pub(in crate::external_content) fn retained_identity(
        &self,
    ) -> anyhow::Result<ProductQualificationConsumerContentIdentity> {
        let context = self
            .policy_source
            .policy
            .consumer_execution_context
            .as_ref()
            .context("prepared consumer content has no signed context")?;
        let identity = ProductQualificationConsumerContentIdentity {
            qualification_use: self.qualification_use()?,
            definitions: self.definitions.clone(),
            declaration_authority: self.declaration_authority.clone(),
            worker_source: self.worker_source.source.clone(),
            worker_profile_hash: self.worker_source.profile.profile_hash.clone(),
            worker_preselection_effective_definition_digest: self
                .worker_source
                .preselection_effective_definition_digest
                .clone(),
            worker_literals: self.worker_literals.clone(),
            runtime_realization: self
                .runtime_realization
                .clone()
                .context("consumer content has no authenticated runtime realization")?,
            environment_realized_effective_definition_digest: self
                .environment
                .realized_effective_definition_digest
                .clone(),
            environment_realizations: self.environment.realizations.clone(),
            executable_search: self.environment.definition.executable_search.clone(),
            process_environment: self.environment.definition.process_environment.clone(),
            runtime_member: self
                .runtime_member
                .clone()
                .context("prepared consumer content has no exact runtime member join")?,
        };
        identity.validate_for(context, &self.definitions)?;
        Ok(identity)
    }

    pub(in crate::external_content) fn into_publication(
        self,
    ) -> anyhow::Result<ryeos_state::PendingCasPublication> {
        self.publication
            .context("prepared consumer content has no staged CAS publication")
    }

    /// Align the direct probe with the signed external Worker route before
    /// verifier contact. This proves only executable-member identity, not
    /// hosted exec-server, placement, or candidate-lifecycle qualification.
    ///
    /// The subject manifest is read in its own guarded segment; producer
    /// recipe resolution then runs unguarded because it starts handler
    /// processes. The manifest is immutable and named by exact hash, so the
    /// member digest derived from it cannot change after the segment ends.
    fn require_external_runtime_member_alignment(
        &mut self,
        state: &AppState,
        authority: &ryeos_state::PinnedStateAuthority,
        limits: ryeos_state::object_closure::ObjectClosureLimits,
        subject_manifest_hash: &str,
    ) -> anyhow::Result<()> {
        require_unguarded_resolution("external runtime member alignment")?;
        let context = self
            .policy_source
            .policy
            .consumer_execution_context
            .as_ref()
            .context("external runtime alignment has no signed consumer context")?;
        let requirement = self
            .worker_source
            .profile
            .external_candidate_requirement()?
            .context("consumer Worker has no external candidate requirement")?;
        if requirement.runtime_product_declaration_id != context.product_declaration_id {
            bail!("external Worker runtime product differs from qualification subject");
        }
        if self.policy_source.policy.producer_scenarios.is_empty() {
            bail!("external runtime qualification has no signed direct probe");
        }
        let (executable_hash, entry_count, total_bytes) = load_runtime_manifest_identity(
            authority,
            limits,
            subject_manifest_hash,
            &requirement.runtime_recipe.executable_relative_path,
        )?;
        if let Some(slot) = &self.runtime_slot {
            if slot.id != context.product_declaration_id {
                bail!("consumer runtime has conflicting product and literal authority");
            }
            let realized =
                realize_runtime_slot(slot, subject_manifest_hash, entry_count, total_bytes);
            if self
                .runtime_realization
                .as_ref()
                .is_some_and(|previous| previous != &realized)
            {
                bail!("consumer runtime product realization changed during alignment");
            }
            self.runtime_realization = Some(realized);
        }
        let runtime = self
            .runtime_realization
            .as_ref()
            .context("consumer runtime realization is absent")?;
        if runtime.id != context.product_declaration_id
            || runtime.manifest_hash != subject_manifest_hash
            || runtime.entry_count != entry_count
            || runtime.total_bytes != total_bytes
        {
            bail!("consumer runtime realization differs from authenticated subject manifest");
        }
        ExternalContentRealizationSet::new(vec![runtime.clone()])?;
        state.engine.with_checked_bundle_generation(|generation| {
            if generation.request_engine_generation_identity()
                != self.definitions.bundle_generation_identity
            {
                bail!("external runtime alignment changed Bundle generation");
            }
            for scenario in self.policy_source.policy.producer_scenarios.values() {
                let recipe_ref = scenario
                    .recipe_ref
                    .as_deref()
                    .context("consumer runtime scenario has no producer recipe")?;
                let recipe = resolve_bundle_producer_recipe_in_generation(generation, recipe_ref)?;
                require_direct_consumer_target(
                    &self.policy_source,
                    &recipe,
                    subject_manifest_hash,
                )?;
                let ProducerExecutableSource::AdmittedRealizationMember {
                    relative_path,
                    executable_sha256,
                    ..
                } = &recipe.recipe.executable_source
                else {
                    bail!("external runtime probe does not target a retained product member");
                };
                if relative_path != &requirement.runtime_recipe.executable_relative_path
                    || executable_sha256 != &executable_hash
                {
                    bail!("external runtime probe differs from the Worker product executable");
                }
            }
            Ok(())
        })?;
        self.runtime_member = Some(ProductQualificationConsumerRuntimeMemberIdentity {
            product_declaration_id: context.product_declaration_id.clone(),
            relative_path: requirement.runtime_recipe.executable_relative_path.clone(),
            executable_sha256: executable_hash,
        });
        Ok(())
    }
}

#[cfg(test)]
impl PreparedBundleConsumerEnvironment {
    pub fn admitted(&self) -> &AdmittedBundleConsumerEnvironment {
        &self.admitted
    }
}

#[cfg(test)]
pub(super) fn prepare_current_bundle_consumer_environment(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
) -> anyhow::Result<Option<PreparedBundleConsumerEnvironment>> {
    let Some(definition) =
        resolve_current_bundle_consumer_environment_definition(state, policy_source, relationship)?
    else {
        return Ok(None);
    };
    let mut publication = None;
    let (realizations, realized_effective_definition_digest) =
        prepare_exact_bundle_consumer_realizations(
            state,
            &definition.definitions.bundle_generation_identity,
            &definition.definitions.environment,
            "config",
            &definition.declarations,
            &mut publication,
        )?;
    Ok(Some(PreparedBundleConsumerEnvironment {
        admitted: AdmittedBundleConsumerEnvironment {
            definition,
            realizations,
            realized_effective_definition_digest,
        },
        _publication: publication,
    }))
}

pub(super) fn prepare_current_bundle_consumer_content_inputs(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
    relationship_ref: &str,
) -> anyhow::Result<Option<PreparedBundleConsumerContentInputs>> {
    let Some(worker) = prepare_current_bundle_consumer_worker_literals(
        state,
        policy_source,
        relationship,
        relationship_ref,
    )?
    else {
        return Ok(None);
    };
    Ok(Some(prepare_bundle_consumer_content_from_worker(
        state,
        policy_source,
        worker,
    )?))
}

/// Assemble source and environment into the same pending publication. The
/// source-specific preparer remains responsible for declaration authority.
fn prepare_bundle_consumer_content_from_worker(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    worker: PreparedBundleConsumerWorkerLiterals,
) -> anyhow::Result<PreparedBundleConsumerContentInputs> {
    let PreparedBundleConsumerWorkerLiterals {
        definitions,
        declaration_authority,
        source,
        literal_realizations,
        runtime_realization,
        runtime_slot,
        mut publication,
    } = worker;
    let environment_definition = resolve_signed_bundle_consumer_environment_definition(
        state,
        policy_source,
        definitions.clone(),
    )?;
    if environment_definition.definitions != definitions {
        bail!("qualification Worker and environment changed Bundle definitions");
    }
    let (realizations, realized_effective_definition_digest) =
        prepare_exact_bundle_consumer_realizations(
            state,
            &definitions.bundle_generation_identity,
            &definitions.environment,
            "config",
            &environment_definition.declarations,
            &mut publication,
        )?;
    Ok(PreparedBundleConsumerContentInputs {
        definitions,
        declaration_authority,
        policy_source: policy_source.clone(),
        worker_source: source,
        worker_literals: literal_realizations,
        runtime_realization,
        runtime_slot,
        environment: AdmittedBundleConsumerEnvironment {
            definition: environment_definition,
            realizations,
            realized_effective_definition_digest,
        },
        runtime_member: None,
        publication,
    })
}

/// Complete activated consumer inputs for an accepted verifier owner. This
/// joins exact content only; no ordinary Worker or qualification is admitted.
pub(super) fn prepare_activated_bundle_consumer_content_inputs(
    state: &AppState,
    operator: &crate::handler_context::HandlerContext,
    prepared: &super::content_qualification::PreparedContentQualificationSource,
    acquisition_mode: crate::managed_external_content_operation::AcquisitionMode,
) -> anyhow::Result<PreparedBundleConsumerContentInputs> {
    let worker = prepare_activated_bundle_consumer_worker_literals(
        state,
        operator,
        prepared,
        acquisition_mode,
    )?;
    let requirement = worker
        .source
        .profile
        .external_candidate_requirement()?
        .context("activated consumer has no external candidate requirement")?;
    if requirement.runtime_authority != ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::ActivatedContent {
        bail!("activated consumer runtime profile selects product authority");
    }
    let mut result = prepare_bundle_consumer_content_from_worker(state, &prepared.policy, worker)?;
    let authority = state.state_store.pinned_state_authority()?;
    let limits = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()?
        .closure_limits()?;
    result.require_external_runtime_member_alignment(
        state,
        &authority,
        limits,
        &prepared.subject.manifest_hash,
    )?;
    prepared.require_current(state, operator, acquisition_mode)?;
    result.retained_identity()?;
    result.require_activated_qualification_use()?;
    Ok(result)
}

/// Fresh selection must use today's signed consumer definitions and exact
/// content, not merely trust the historical verifier capsule. This check does
/// not grant a qualification claim; applied-runtime parity remains separate.
///
/// The comparison covers every signed and derived field except the bundle
/// generation identity. That identity is process-local (it is renewed by every
/// daemon start and bundle install, and another node's can never equal this
/// one's), while a qualification is a durable record selected across restarts
/// here and accepted as testimony elsewhere.
///
/// The retained closure is checked in a guarded segment; current consumer
/// preparation then runs unguarded because it resolves signed definitions.
pub(in crate::external_content) fn require_current_consumer_content_for_selection(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
    evidence: &ProductQualificationEvidence,
    subject_manifest_hash: &str,
    origin: QualificationOrigin,
) -> anyhow::Result<()> {
    let (retained, current) = prepare_current_consumer_content_for_selection(
        state,
        authority,
        limits,
        policy_source,
        relationship,
        evidence,
        subject_manifest_hash,
        origin,
    )?;
    if current.portable() != retained.portable() {
        bail!("current consumer source, environment or runtime member changed");
    }
    Ok(())
}

/// Which node issued the qualification being selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::external_content) enum QualificationOrigin {
    /// This node issued it, so its retained consumer content lives in this
    /// node's CAS and must still be complete there.
    Local,
    /// Another node issued it and testified to it. Its retained content lives
    /// there; this node compares the content-addressed identity only, against
    /// what it prepares from its own signed Bundles.
    Remote,
}

/// The retained content of the evidence (for a local qualification, after its
/// closure is confirmed in this node's CAS), and the content this node
/// prepares today for the same relationship aligned to the selected runtime
/// member.
#[allow(clippy::too_many_arguments)]
fn prepare_current_consumer_content_for_selection<'a>(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
    evidence: &'a ProductQualificationEvidence,
    subject_manifest_hash: &str,
    origin: QualificationOrigin,
) -> anyhow::Result<(
    &'a ProductQualificationConsumerContentIdentity,
    ProductQualificationConsumerContentIdentity,
)> {
    let retained = evidence
        .consumer_content
        .as_ref()
        .context("consumer qualification evidence has no retained content")?;
    if origin == QualificationOrigin::Local {
        with_state_guard(authority, |guard| {
            require_retained_consumer_content_closure(authority, guard, limits, retained)
        })?;
    }
    let mut current = prepare_current_bundle_consumer_content_inputs(
        state,
        policy_source,
        relationship,
        &retained
            .declaration_authority
            .captured_relationship()?
            .canonical_ref,
    )?
    .context("current signed consumer content is absent")?;
    current.require_external_runtime_member_alignment(
        state,
        authority,
        limits,
        subject_manifest_hash,
    )?;
    Ok((retained, current.retained_identity()?))
}

pub(super) fn prepare_current_bundle_consumer_worker_literals(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
    relationship_ref: &str,
) -> anyhow::Result<Option<PreparedBundleConsumerWorkerLiterals>> {
    let Some(definitions) =
        resolve_current_bundle_consumer_definitions(state, policy_source, relationship)?
    else {
        return Ok(None);
    };
    Ok(Some(prepare_signed_bundle_consumer_worker_literals(
        state,
        policy_source,
        definitions,
        ConsumerLiteralAuthority::CapturedProduct {
            relationship,
            relationship_ref,
        },
    )?))
}

enum ConsumerLiteralAuthority<'a> {
    CapturedProduct {
        relationship: &'a ryeos_state::external_content::products::composition::ProductRelationship,
        relationship_ref: &'a str,
    },
    ActivatedContent(&'a super::content_qualification::PreparedContentQualificationSource),
}

pub(super) fn prepare_activated_bundle_consumer_worker_literals(
    state: &AppState,
    operator: &crate::handler_context::HandlerContext,
    prepared: &super::content_qualification::PreparedContentQualificationSource,
    acquisition_mode: crate::managed_external_content_operation::AcquisitionMode,
) -> anyhow::Result<PreparedBundleConsumerWorkerLiterals> {
    prepared.require_current(state, operator, acquisition_mode)?;
    let definitions = resolve_current_signed_bundle_consumer_definitions(state, &prepared.policy)?
        .context("activated consumer has no signed execution context")?;
    let result = prepare_signed_bundle_consumer_worker_literals(
        state,
        &prepared.policy,
        definitions,
        ConsumerLiteralAuthority::ActivatedContent(prepared),
    )?;
    prepared.require_current(state, operator, acquisition_mode)?;
    Ok(result)
}

fn prepare_signed_bundle_consumer_worker_literals(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    definitions: ProductQualificationConsumerDefinitionIdentity,
    authority: ConsumerLiteralAuthority<'_>,
) -> anyhow::Result<PreparedBundleConsumerWorkerLiterals> {
    let activated = matches!(&authority, ConsumerLiteralAuthority::ActivatedContent(_));
    let activated_subject = match &authority {
        ConsumerLiteralAuthority::ActivatedContent(prepared) => Some(&prepared.subject.realization),
        ConsumerLiteralAuthority::CapturedProduct { .. } => None,
    };
    let context = policy_source
        .policy
        .consumer_execution_context
        .as_ref()
        .context("qualification consumer context is absent")?;
    let source = crate::source_closure_admission::prepare_bundle_structured_worker_profile(
        state,
        &context.worker_ref,
    )?;
    require_consumer_worker_matches_definitions(&definitions, source.admitted())?;
    let (source, source_publication) = source.into_staged_parts();
    let mut publication = Some(
        source_publication.context("qualification Worker source has no staged CAS publication")?,
    );
    let (literal_realizations, runtime_realization, runtime_slot, declaration_authority) =
        state.engine.with_checked_bundle_generation(|generation| {
            if generation.request_engine_generation_identity()
                != definitions.bundle_generation_identity
            {
                bail!("qualification Worker changed Bundle generation before literal admission");
            }
            let mut resolution = resolve_consumer_definition_in_generation(
                generation,
                &context.worker_ref,
                "worker",
            )?;
            if consumer_definition_identity(&resolution)? != definitions.worker {
                bail!("qualification Worker changed signed definition before literal admission");
            }
            let mut runtime_slot = None;
            let declaration_authority = match authority {
                ConsumerLiteralAuthority::CapturedProduct { relationship, relationship_ref } => {
            let relationship_definition =
                resolve_consumer_definition_in_generation(generation, relationship_ref, "config")?;
            let relationship_identity = consumer_definition_identity(&relationship_definition)?;
            let signed_relationships =
            ryeos_state::external_content::products::composition::ProductRelationships::from_value(
                relationship_definition
                    .composed
                    .composed
                    .get("product_relationships")
                    .context("qualification product relationship Config has no relationships")?
                    .clone(),
            )?;
            if signed_relationships.select(&relationship.name)? != relationship {
                bail!("qualification relationship differs from its current signed Config");
            }
            let contract = state
                .engine
                .kinds
                .get("worker")
                .and_then(|schema| schema.external_content_contract())
                .context("qualification Worker has no signed content contract")?;
            let declarer = ryeos_engine::external_content::declaring_authority(&resolution)?;
            let shape = ryeos_engine::external_content::authored_external_content_shape(
                &resolution.composed.composed,
                Some(contract),
                declarer,
            )?
            .context("qualification Worker has no signed content shape")?;
            if shape.product_slots.len() != 1
                || shape.product_slots[0].id != context.product_declaration_id
                || shape.product_slots[0].relationship != relationship.name
                || shape.product_slots[0].relationship_ref != relationship_ref
            {
                bail!("qualification Worker product slot differs from signed relationship");
            }
            runtime_slot = Some(shape.product_slots[0].clone());
            ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority::CapturedProduct { relationship_definition: relationship_identity }
                }
                ConsumerLiteralAuthority::ActivatedContent(prepared) => {
                    use ryeos_state::external_content::products::qualification::QualificationConsumerDeclarationAuthority;
                    let contract = state.engine.kinds.get("worker").and_then(|schema| schema.external_content_contract())
                        .context("activated Worker has no signed content contract")?;
                    let shape = ryeos_engine::external_content::authored_external_content_shape(
                        &resolution.composed.composed, Some(contract), ryeos_engine::external_content::declaring_authority(&resolution)?,
                    )?.context("activated Worker has no signed content shape")?;
                    if !shape.product_slots.is_empty() {
                        bail!("activated Worker cannot mix product selection with runtime literals");
                    }
                    let QualificationConsumerDeclarationAuthority::ActivatedContent { activation_definition, declaration_id, allowance } = &prepared.declaration_authority else {
                        bail!("activated consumer preparation has product authority");
                    };
                    let activation = resolve_consumer_definition_in_generation(generation, &activation_definition.canonical_ref, "config")?;
                    if consumer_definition_identity(&activation)? != *activation_definition
                        || prepared.subject.consumer_ref != definitions.worker.canonical_ref
                        || prepared.subject.declaration_id != *declaration_id
                        || context.product_declaration_id != *declaration_id {
                        bail!("activated consumer definition differs from authenticated preparation");
                    }
                    let declarations: Vec<ryeos_engine::external_content::ExternalContentDeclaration> = serde_json::from_value(
                        resolution.composed.composed.get("external_content").cloned().context("activated Worker has no content declarations")?
                    )?;
                    let declaration = declarations.iter().find(|entry| entry.id == *declaration_id)
                        .context("activated Worker subject declaration is absent")?;
                    if declaration.qualification_allowance.as_ref() != Some(allowance)
                        || declaration.digest.as_deref() != Some(prepared.subject.manifest_hash.as_str())
                        || declaration.kind != prepared.subject.realization.kind
                        || declaration.mode != prepared.subject.realization.mode
                        || declaration.mount_root != prepared.subject.realization.mount_root
                        || declaration.mount != prepared.subject.realization.mount
                        || declaration.locator.is_some() {
                        bail!("activated Worker declaration differs from authenticated content");
                    }
                    prepared.declaration_authority.clone()
                }
            };
            resolution
                .composed
                .derived
                .insert(SOURCE_CLOSURE_DERIVED_KEY.into(), source.source.to_value()?);
            crate::effective_program_preparation::prepare_hookless_preselection_effective_program(
                &state.engine,
                "worker",
                &mut resolution,
            )?;
            if resolution.effective_definition_digest()?.as_str()
                != source.preselection_effective_definition_digest
            {
                bail!("qualification Worker source-derived D0 changed before literal admission");
            }
            let roots = state.engine.resolution_roots(None, LogicalProject::Absent(LogicalProjectAbsence::Projectless));
            let declarations = if activated {
                let contract = state.engine.kinds.get("worker").and_then(|schema| schema.external_content_contract());
                let declarations = ryeos_engine::external_content::effective_external_content_declarations(
                    &resolution, contract, ryeos_engine::external_content::declaring_authority(&resolution)?,
                )?.context("activated Worker has no literal declarations")?;
                if declarations.is_empty() || declarations.iter().any(|entry|
                    entry.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
                        || entry.locator.is_some() || entry.bundle_binary.is_some() || entry.digest.is_none()) {
                    bail!("activated Worker requires exact pinned literal declarations");
                }
                crate::external_content_admission::admit_external_realizations_in_publication(
                    state, &state.engine, "worker", &mut resolution, &roots,
                    &SubjectResolutionAuthority::Projectless, None, &mut publication,
                )?.context("activated Worker produced no exact realizations")?;
                declarations
            } else {
            let (_admitted, declarations) = crate::external_content_admission::
                admit_pending_consumer_literal_realizations_in_publication(
                    state,
                    &state.engine,
                    "worker",
                    &mut resolution,
                    &roots,
                    &mut publication,
                )?;
                declarations
            };
            let literals = ExternalContentRealizationSet::from_value(
                resolution
                    .composed
                    .derived
                    .get(EXTERNAL_REALIZATIONS_DERIVED_KEY)
                    .context("qualification Worker omitted literal realization projection")?,
            )?;
            if literals.iter().len() != declarations.len()
                || declarations.iter().any(|declaration| {
                    !literals.iter().any(|realized| {
                        realized.id == declaration.id
                            && realized.kind == declaration.kind
                            && realized.mode == declaration.mode
                            && Some(realized.manifest_hash.as_str())
                                == declaration.digest.as_deref()
                            && realized.mount_root == declaration.mount_root
                            && realized.mount == declaration.mount
                    })
                })
            {
                bail!("qualification Worker literals differ from signed declarations");
            }
            // Admission above checks every signed declaration before separating
            // the subject. A subject is runtime authority, not a second Worker
            // literal authority. Captured products are joined later from their
            // authenticated manifest and signed product slot.
            let runtime_realization = if let Some(subject) = activated_subject {
                let realized = literals.iter().find(|entry| entry.id == context.product_declaration_id)
                    .context("activated consumer runtime realization is absent")?;
                if realized != subject {
                    bail!("activated consumer runtime differs from authenticated subject");
                }
                Some(realized.clone())
            } else {
                None
            };
            let literals = ExternalContentRealizationSet::new(literals.iter()
                .filter(|entry| entry.id != context.product_declaration_id)
                .cloned().collect())?;
            Ok((literals, runtime_realization, runtime_slot, declaration_authority))
        })?;
    Ok(PreparedBundleConsumerWorkerLiterals {
        definitions,
        declaration_authority,
        source,
        literal_realizations,
        runtime_realization,
        runtime_slot,
        publication,
    })
}

fn prepare_exact_bundle_consumer_realizations(
    state: &AppState,
    bundle_generation_identity: &str,
    definition: &ProductQualificationBundleDefinitionIdentity,
    kind: &str,
    declarations: &[ryeos_engine::external_content::ExternalContentDeclaration],
    publication: &mut Option<ryeos_state::PendingCasPublication>,
) -> anyhow::Result<(ExternalContentRealizationSet, String)> {
    state.engine.with_checked_bundle_generation(|generation| {
        if generation.request_engine_generation_identity() != bundle_generation_identity {
            bail!("qualification consumer changed Bundle generation before realization");
        }
        let mut resolution =
            resolve_consumer_definition_in_generation(generation, &definition.canonical_ref, kind)?;
        if consumer_definition_identity(&resolution)? != *definition {
            bail!("qualification consumer changed signed definition before realization");
        }
        let roots = state.engine.resolution_roots(
            None,
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        );
        let _admitted =
            crate::external_content_admission::admit_external_realizations_in_publication(
                state,
                &state.engine,
                kind,
                &mut resolution,
                &roots,
                &SubjectResolutionAuthority::Projectless,
                None,
                publication,
            )?
            .context("qualification consumer produced no external realization")?;
        let realizations = ExternalContentRealizationSet::from_value(
            resolution
                .composed
                .derived
                .get(EXTERNAL_REALIZATIONS_DERIVED_KEY)
                .context("qualification consumer omitted exact realization projection")?,
        )?;
        if realizations.iter().len() != declarations.len() {
            bail!("qualification consumer realization count differs from signed content");
        }
        for declaration in declarations {
            let realized = realizations
                .iter()
                .find(|realized| realized.id == declaration.id)
                .context("qualification consumer realization is absent")?;
            if realized.kind != declaration.kind
                || realized.mode != declaration.mode
                || Some(realized.manifest_hash.as_str()) != declaration.digest.as_deref()
                || realized.mount_root != declaration.mount_root
                || realized.mount != declaration.mount
            {
                bail!("qualification consumer realization differs from signed declaration");
            }
        }
        Ok((
            realizations,
            resolution
                .effective_definition_digest()?
                .as_str()
                .to_owned(),
        ))
    })
}

#[cfg(test)]
pub(super) fn resolve_current_bundle_consumer_environment_definition(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
) -> anyhow::Result<Option<CurrentBundleConsumerEnvironmentDefinition>> {
    let Some(definitions) =
        resolve_current_bundle_consumer_definitions(state, policy_source, relationship)?
    else {
        return Ok(None);
    };
    Ok(Some(resolve_signed_bundle_consumer_environment_definition(
        state,
        policy_source,
        definitions,
    )?))
}

/// Admit the environment half against already admitted consumer definitions.
/// The source owner validates product or activation authority separately;
/// this shared join cannot manufacture either source or a runtime claim.
pub(super) fn resolve_signed_bundle_consumer_environment_definition(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    definitions: ProductQualificationConsumerDefinitionIdentity,
) -> anyhow::Result<CurrentBundleConsumerEnvironmentDefinition> {
    let context = policy_source
        .policy
        .consumer_execution_context
        .as_ref()
        .context("qualification consumer context is absent")?;
    definitions.validate_for(context)?;
    let (declarations, executable_search, process_environment) =
        state.engine.with_checked_bundle_generation(|generation| {
            if generation.request_engine_generation_identity()
                != definitions.bundle_generation_identity
            {
                bail!("qualification environment changed Bundle generation");
            }
            if resolve_current_bundle_qualification_policy_in_generation(
                generation,
                &policy_source.canonical_ref,
            )? != *policy_source
            {
                bail!("qualification environment policy changed after admission");
            }
            let environment = resolve_consumer_definition_in_generation(
                generation,
                &context.environment_ref,
                "config",
            )?;
            let worker_execution = resolve_consumer_definition_in_generation(
                generation,
                &context.worker_execution_ref,
                "worker_execution",
            )?;
            if consumer_definition_identity(&environment)? != definitions.environment
                || consumer_definition_identity(&worker_execution)? != definitions.worker_execution
            {
                bail!("qualification environment definitions changed after admission");
            }
            let authored = &environment.composed.composed;
            if authored
                .get("worker_ref")
                .and_then(serde_json::Value::as_str)
                != Some(context.worker_ref.as_str())
            {
                bail!("qualification environment names a different Worker");
            }
            let configuration = authored
                .get("configuration")
                .context("qualification environment has no configuration")?;
            let executable_search: Vec<ExecutableSearchPathEntry> = serde_json::from_value(
                configuration
                    .get("executable_search")
                    .cloned()
                    .context("qualification environment has no executable search")?,
            )?;
            let process_environment: BTreeMap<String, SessionProcessEnvironmentValue> =
                serde_json::from_value(
                    configuration
                        .get("process_environment")
                        .cloned()
                        .context("qualification environment has no process environment")?,
                )?;
            if executable_search.len() > ryeos_state::objects::MAX_EXECUTABLE_SEARCH_PATH_ENTRIES {
                bail!("qualification environment executable search exceeds bound");
            }
            let mut search_ids = std::collections::BTreeSet::new();
            for entry in &executable_search {
                entry.validate()?;
                if !search_ids.insert((&entry.realization_id, &entry.relative_directory)) {
                    bail!("qualification environment has duplicate executable search");
                }
            }
            ryeos_state::objects::validate_session_process_environment(&process_environment)?;
            let execution_config = worker_execution
                .composed
                .composed
                .get("config")
                .context("qualification WorkerExecution has no config")?;
            if execution_config
                .get("environment_binding")
                .and_then(serde_json::Value::as_str)
                != Some(context.environment_binding.as_str())
            {
                bail!("qualification WorkerExecution environment binding differs from policy");
            }
            let execution_worker = execution_config
                .get("worker_ref")
                .context("qualification WorkerExecution has no worker_ref")?;
            if !execution_worker.is_null()
                && execution_worker.as_str() != Some(context.worker_ref.as_str())
            {
                bail!("qualification WorkerExecution names a different Worker");
            }
            let contract = state
                .engine
                .kinds
                .get("config")
                .and_then(|schema| schema.external_content_contract());
            let declarer = ryeos_engine::external_content::declaring_authority(&environment)?;
            let declarations =
                ryeos_engine::external_content::effective_external_content_declarations(
                    &environment,
                    contract,
                    declarer,
                )?
                .context("qualification environment has no external-content declaration")?;
            if declarations.is_empty()
                || declarations.iter().any(|declaration| {
                    declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
                        || declaration.locator.is_some()
                        || declaration.digest.is_none()
                })
            {
                bail!("qualification environment requires exact pinned tree declarations");
            }
            for entry in &executable_search {
                if !declarations.iter().any(|declaration| {
                    declaration.id == entry.realization_id
                        && declaration.kind
                            == ryeos_engine::external_content::ExternalContentKind::Tree
                }) {
                    bail!("qualification executable search names absent or non-tree content");
                }
            }
            ryeos_state::external_execution::admission::ensure_no_delivered_secrets(
                &process_environment,
            )?;
            for value in process_environment.values() {
                let SessionProcessEnvironmentValue::RealizationPath { realization_id, .. } = value
                else {
                    continue;
                };
                if !declarations.iter().any(|declaration| {
                    declaration.id == *realization_id
                        && declaration.kind
                            == ryeos_engine::external_content::ExternalContentKind::Tree
                }) {
                    bail!("qualification process environment names absent or non-tree content");
                }
            }
            Ok((declarations, executable_search, process_environment))
        })?;
    Ok(CurrentBundleConsumerEnvironmentDefinition {
        definitions,
        declarations,
        executable_search,
        process_environment,
    })
}

pub(super) fn resolve_consumer_definition_in_generation(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    item_ref: &str,
    kind: &str,
) -> anyhow::Result<ResolutionOutput> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)?;
    if canonical.to_string() != item_ref || canonical.suffix.is_some() || canonical.kind != kind {
        bail!("qualification consumer definition must be an exact {kind} Bundle ref");
    }
    let resolution =
        generation.effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            item_ref: canonical,
            expected_kind: Some(kind.into()),
            project_root: None,
            subject_resolution_authority: SubjectResolutionAuthority::Projectless,
        })?;
    if resolution.root.resolved_ref != item_ref
        || resolution.effective_trust_class != TrustClass::TrustedBundle
        || resolution.root.source_space != ItemSpace::Bundle
        || !matches!(resolution.root.source_root, ItemSourceRoot::Bundle { .. })
        || resolution.root.signer_fingerprint.is_none()
    {
        bail!("qualification consumer definition must resolve from a trusted Bundle");
    }
    Ok(resolution)
}

fn consumer_definition_identity(
    resolution: &ResolutionOutput,
) -> anyhow::Result<ProductQualificationBundleDefinitionIdentity> {
    let identity = ProductQualificationBundleDefinitionIdentity {
        canonical_ref: resolution.root.resolved_ref.clone(),
        raw_content_digest: resolution.root.raw_content_digest.clone(),
        effective_definition_digest: resolution.effective_definition_digest()?.as_str().into(),
        publisher_fingerprint: resolution
            .root
            .signer_fingerprint
            .clone()
            .context("consumer Bundle definition has no publisher")?,
    };
    identity.validate()?;
    Ok(identity)
}

/// Re-resolve a finite producer scenario from the exact current signed Bundle
/// generation. The callback supplies only `scenario_id`; the sealed purpose
/// selects the policy and that policy selects the Config recipe. This is a
/// preflight identity, not a process-launch grant. Callers must retain its
/// identity in the attempt journal and recheck it at the irreversible release.
pub fn resolve_current_bundle_producer_recipe_for_purpose(
    state: &AppState,
    purpose: &ryeos_state::external_content::qualification_execution::QualificationExecutionPurposeView<'_>,
    scenario_id: &str,
) -> anyhow::Result<CurrentBundleProducerRecipe> {
    state.engine.with_checked_bundle_generation(|generation| {
        require_admitted_purpose_generation(purpose, generation)?;
        resolve_current_bundle_producer_recipe_for_purpose_in_generation(
            state,
            generation,
            purpose,
            scenario_id,
        )
    })
}

fn resolve_current_bundle_producer_recipe_for_purpose_in_generation(
    state: &AppState,
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    purpose: &ryeos_state::external_content::qualification_execution::QualificationExecutionPurposeView<'_>,
    scenario_id: &str,
) -> anyhow::Result<CurrentBundleProducerRecipe> {
    let current_policy = resolve_current_bundle_qualification_policy_in_generation(
        generation,
        &purpose.policy_source().canonical_ref,
    )?;
    if &current_policy != purpose.policy_source() {
        bail!("qualification producer policy changed after root admission");
    }
    let scenario = current_policy
        .policy
        .producer_scenarios
        .get(scenario_id)
        .context("qualification producer scenario is not signed in the admitted policy")?;
    let recipe_ref = scenario
        .recipe_ref
        .as_deref()
        .context("qualification scenario has no producer recipe")?;
    let current = resolve_bundle_producer_recipe_in_generation(generation, recipe_ref)?;
    require_direct_consumer_target(&current_policy, &current, purpose.subject_manifest_hash())?;
    if let Some(content) = purpose.consumer_content() {
        let ProducerExecutableSource::AdmittedRealizationMember {
            relative_path,
            executable_sha256,
            ..
        } = &current.recipe.executable_source
        else {
            bail!("qualification direct probe no longer selects a product member");
        };
        if relative_path != &content.runtime_member.relative_path
            || executable_sha256 != &content.runtime_member.executable_sha256
        {
            bail!("qualification direct probe differs from retained consumer runtime member");
        }
    }
    state
        .node_policy
        .require::<NodeExecutionAdmissionPolicy>()?
        .admit_producer_bounds(&current.recipe.bounds)?;
    let admitted = purpose
        .producer_recipe_sources()
        .get(scenario_id)
        .context("qualification purpose did not admit the selected producer scenario")?;
    if current.source_identity()?.content_identity() != admitted.content_identity() {
        bail!("qualification producer recipe changed after root admission");
    }
    Ok(current)
}

/// Precontact identity for one accepted qualification-only Worker root. This
/// retains authenticated immutable inputs, but grants no placement, provider
/// contact, channel, or qualification claim.
pub struct PreparedExternalQualificationRoot {
    invocation: crate::external_qualification_invocation::QualificationInvocation,
    callback_expiry: Option<lillux::time::MonotonicDeadline>,
    worker_execution_expiry: lillux::time::MonotonicDeadline,
    worker_launch_contract: QualificationWorkerLaunchContract,
    coordinate: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    qualification_operation_id: String,
    capsule: ryeos_state::objects::AdmittedLaunchCapsule,
    purpose: ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    program: AdmittedExternalQualificationSessionProgram,
    worker_profile: ryeos_state::objects::AdmittedStructuredSessionProfile,
    worker_source_owner: ryeos_state::objects::SourceOwnerIdentity,
}

impl PreparedExternalQualificationRoot {
    pub fn worker_launch_contract(&self) -> &QualificationWorkerLaunchContract {
        &self.worker_launch_contract
    }

    /// Bound execution and its waits by the original callback clock. Fresh
    /// authentication cannot renew this limit. Retained cleanup uses its own
    /// authority and deadlines, including after callback expiry.
    pub fn cap_execution_deadline(
        &self,
        deadline: lillux::time::MonotonicDeadline,
    ) -> lillux::time::MonotonicDeadline {
        let deadline = deadline.min(self.worker_execution_expiry);
        self.callback_expiry
            .map_or(deadline, |expiry| deadline.min(expiry))
    }

    /// Re-authenticate a new effect under the original invocation. Historical
    /// observations and cleanup use retained custody instead of this method.
    pub(crate) fn authenticate_invocation(
        &self,
        state: &AppState,
    ) -> anyhow::Result<AuthenticatedConsumerRoot> {
        let authority = state.state_store.pinned_state_authority()?;
        let guard = authority.acquire_shared_guard()?;
        let limits = state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()?
            .closure_limits()?;
        let admitted = self.invocation.authenticate(
            state,
            &authority,
            &guard,
            limits,
            &self.coordinate,
            &self.qualification_operation_id,
        )?;
        if admitted.purpose() != &self.purpose
            || admitted.accepted_project_authority() != &self.capsule.project_authority
            || self.capsule.content_hash()? != self.coordinate.accepted_capsule_hash
        {
            bail!("Q fresh effect changed its original invoking root");
        }
        authority.ensure_guard(&guard)?;
        Ok(admitted)
    }
    pub fn capsule(&self) -> &ryeos_state::objects::AdmittedLaunchCapsule {
        &self.capsule
    }

    pub fn purpose(
        &self,
    ) -> &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose {
        &self.purpose
    }

    pub fn program(&self) -> &AdmittedExternalQualificationSessionProgram {
        &self.program
    }

    pub fn worker_profile(&self) -> &ryeos_state::objects::AdmittedStructuredSessionProfile {
        &self.worker_profile
    }

    /// Resolve the Worker used by a local plan under the caller's one checked
    /// Bundle generation. The accepted root owns the source/profile/use; the
    /// current signed WorkerExecution owns the session selection.
    pub(crate) fn current_local_worker_resolution(
        &self,
        generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    ) -> anyhow::Result<ResolutionOutput> {
        require_admitted_bundle_generation(&self.purpose, generation)?;
        let (worker, contract) = derive_qualification_worker_resolution(
            &self.purpose,
            &self.program,
            &self.worker_profile,
            &self.worker_source_owner,
            &self.coordinate,
            generation,
        )?;
        if contract != self.worker_launch_contract {
            bail!("qualification-only Worker launch bindings changed after root preparation");
        }
        Ok(worker)
    }
}

/// A qualification-only launch runs in the Bundle generation its root was
/// admitted under. The generation identity is process-local, so this is a
/// launch-time freshness check only; re-verifying a retained proof later
/// compares the signed definitions instead.
fn require_admitted_bundle_generation(
    purpose: &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
) -> anyhow::Result<()> {
    purpose
        .consumer_content
        .as_ref()
        .context("qualification-only root has no accepted Worker content")?;
    require_admitted_purpose_generation(&purpose.execution_view()?, generation)
}

/// The launch-time half of [`require_admitted_bundle_generation`] for a
/// purpose view: the consumer definitions and every producer recipe source
/// the purpose admitted were resolved under this generation.
fn require_admitted_purpose_generation(
    purpose: &ryeos_state::external_content::qualification_execution::QualificationExecutionPurposeView<'_>,
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
) -> anyhow::Result<()> {
    let current = generation.request_engine_generation_identity();
    if purpose
        .consumer_content()
        .is_some_and(|content| content.definitions.bundle_generation_identity != current)
        || purpose
            .producer_recipe_sources()
            .values()
            .any(|source| source.bundle_generation_identity != current)
    {
        bail!("qualification purpose changed its admitted Bundle generation");
    }
    Ok(())
}

fn derive_qualification_worker_resolution(
    purpose: &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    program: &AdmittedExternalQualificationSessionProgram,
    worker_profile: &ryeos_state::objects::AdmittedStructuredSessionProfile,
    worker_source_owner: &ryeos_state::objects::SourceOwnerIdentity,
    coordinate: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
) -> anyhow::Result<(ResolutionOutput, QualificationWorkerLaunchContract)> {
    program.validate_against_purpose(purpose)?;
    let content = purpose
        .consumer_content
        .as_ref()
        .context("qualification-only root has no accepted Worker content")?;
    if worker_profile.profile_hash != content.worker_profile_hash
        || program.qualification_use.profile_hash != worker_profile.profile_hash
    {
        bail!("qualification-only Worker profile differs from accepted use");
    }
    let context = purpose
        .policy_source
        .policy
        .consumer_execution_context
        .as_ref()
        .context("qualification-only root has no signed consumer context")?;
    content.definitions.validate_for(context)?;
    if resolve_current_bundle_qualification_policy_in_generation(
        generation,
        &purpose.policy_source.canonical_ref,
    )? != purpose.policy_source
    {
        bail!("qualification-only Worker changed its accepted policy");
    }
    let worker =
        resolve_consumer_definition_in_generation(generation, &context.worker_ref, "worker")?;
    let environment =
        resolve_consumer_definition_in_generation(generation, &context.environment_ref, "config")?;
    let worker_execution = resolve_consumer_definition_in_generation(
        generation,
        &context.worker_execution_ref,
        "worker_execution",
    )?;
    if consumer_definition_identity(&worker)? != content.definitions.worker
        || consumer_definition_identity(&environment)? != content.definitions.environment
        || consumer_definition_identity(&worker_execution)? != content.definitions.worker_execution
    {
        bail!("qualification-only Worker definitions changed after admission");
    }
    if crate::source_closure_admission::source_owner_identity(&worker)? != *worker_source_owner {
        bail!("qualification-only Worker source owner changed after admission");
    }
    if environment
        .composed
        .composed
        .get("worker_ref")
        .and_then(serde_json::Value::as_str)
        != Some(context.worker_ref.as_str())
    {
        bail!("qualification-only environment names a different Worker");
    }
    let execution_config = worker_execution
        .composed
        .composed
        .get("config")
        .context("qualification-only WorkerExecution has no config")?;
    let execution_worker = execution_config
        .get("worker_ref")
        .context("qualification-only WorkerExecution has no worker_ref")?;
    if execution_config
        .get("environment_binding")
        .and_then(serde_json::Value::as_str)
        != Some(context.environment_binding.as_str())
        || (!execution_worker.is_null()
            && execution_worker.as_str() != Some(context.worker_ref.as_str()))
    {
        bail!("qualification-only WorkerExecution differs from signed Worker binding");
    }
    let request = purpose
        .policy_source
        .policy
        .producer_scenarios
        .get(&coordinate.scenario_id)
        .and_then(|scenario| scenario.consumer_worker_request.as_ref())
        .context("qualification-only Worker has no signed launch selection")?;
    let contract = QualificationWorkerLaunchContract::from_accepted(
        execution_config,
        &environment.composed.composed,
        &worker_profile.contract,
        request,
    )?;
    Ok((worker, contract))
}

/// Join a CAS-authenticated accepted root, its retained product witness, and
/// the exact signed Worker profile compiled from its retained CAS source.
/// Current Bundle policy and consumer definitions must still be the same
/// signed generation as the accepted purpose. This performs no effect.
pub fn prepare_external_qualification_root(
    state: &AppState,
    context: &HandlerContext,
    coordinate: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    qualification_operation_id: &str,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
) -> anyhow::Result<PreparedExternalQualificationRoot> {
    prepare_external_qualification_root_for_invocation(
        state,
        &crate::external_qualification_invocation::QualificationInvocation::operator(context),
        coordinate,
        qualification_operation_id,
        limits,
    )
}

/// Resolve the same retained Worker under the actual invoking verifier or
/// independently admitted operator. Invocation identity is not source authority.
pub fn prepare_external_qualification_root_for_invocation(
    state: &AppState,
    invocation: &crate::external_qualification_invocation::QualificationInvocation,
    coordinate: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    qualification_operation_id: &str,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
) -> anyhow::Result<PreparedExternalQualificationRoot> {
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let admission = invocation.authenticate(
        state,
        &authority,
        &guard,
        limits,
        coordinate,
        qualification_operation_id,
    )?;
    let purpose = admission.purpose();
    let content = purpose
        .consumer_content
        .as_ref()
        .context("qualification-only root has no accepted Worker content")?;
    let (profile, owner) =
        crate::source_closure_admission::compile_retained_structured_worker_profile(
            &authority,
            &guard,
            &content.worker_source,
        )?;
    profile.validate()?;
    if profile.profile_hash != content.worker_profile_hash
        || owner.item_kind != "worker"
        || owner.canonical_ref != content.definitions.worker.canonical_ref
        || owner.root_raw_content_digest != content.definitions.worker.raw_content_digest
        || owner.signer_fingerprint != content.definitions.worker.publisher_fingerprint
        || !matches!(
            owner.source_space,
            ryeos_state::objects::SourceSpaceIdentity::Bundle
        )
        || !matches!(
            owner.source_root,
            ryeos_state::objects::SourceRootIdentity::Bundle { .. }
        )
    {
        bail!("qualification-only Worker source differs from accepted signed definition");
    }
    let (witness_hash, witness_source, _) = purpose.subject.captured_product()?;
    let product = super::product_receipt::load_product_source(
        state,
        &authority,
        &guard,
        limits,
        admission.owner_principal(),
        witness_hash,
        witness_source,
        super::product_receipt::ProductSourceVerification::Retained,
    )?;
    let program = AdmittedExternalQualificationSessionProgram::from_authenticated_inputs(
        purpose, &profile, &product,
    )?;
    let (chain_root_id, capsule_hash, capsule) = state
        .state_store
        .admitted_launch_capsule_with_coordinates(&coordinate.accepted_root_id)?
        .context("qualification-only accepted root has no retained capsule")?;
    if chain_root_id != coordinate.accepted_root_id
        || capsule_hash != coordinate.accepted_capsule_hash
        || capsule.project_authority != *admission.accepted_project_authority()
    {
        bail!("qualification-only root changed its authenticated capsule coordinate");
    }
    let sealed = crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
        &capsule,
    )?;
    if sealed.qualification_purpose() != Some(purpose) {
        bail!("qualification-only root changed its sealed purpose");
    }
    // The retained reads above are complete. Current Worker definition
    // resolution starts handler processes, so release the guard first; every
    // later effect re-authenticates this invocation under its own guard.
    authority.ensure_guard(&guard)?;
    drop(guard);
    let (_, worker_launch_contract) =
        state.engine.with_checked_bundle_generation(|generation| {
            require_admitted_bundle_generation(purpose, generation)?;
            derive_qualification_worker_resolution(
                purpose, &program, &profile, &owner, coordinate, generation,
            )
        })?;
    // One clock captured for this prepared root, never refreshed by admission
    // rechecks or by successful setup/turn. Cleanup retains its own window.
    let worker_execution_expiry = lillux::time::MonotonicDeadline::after(
        lillux::time::Duration::from_secs(worker_launch_contract.max_lifetime_seconds),
    );
    Ok(PreparedExternalQualificationRoot {
        invocation: invocation.clone(),
        callback_expiry: admission.callback_expiry(),
        worker_execution_expiry,
        worker_launch_contract,
        coordinate: coordinate.clone(),
        qualification_operation_id: qualification_operation_id.to_owned(),
        capsule,
        purpose: purpose.clone(),
        program,
        worker_profile: profile,
        worker_source_owner: owner,
    })
}

/// Retained guest delivery inputs from a born root and its authenticated CAS
/// closure. These are read-only data custody, not reservation/contact authority.
/// The product-edge verifier renders its own input record from these values;
/// generic execution redeems the purpose's existing realization leases.
pub struct PreparedRetainedConsumerVerifier {
    purpose: ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    coordinate: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    selection: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection,
    lane: PreparedConsumerLane,
    payload: lillux::InheritedDescriptorAuthority,
}

/// What the retained delivery carries beyond the verifier executable. A Worker
/// consumer needs the reproduced Worker requirement; a probe needs only the
/// signed archive members, captured and digest-checked against the retained
/// source.
pub enum PreparedConsumerLane {
    Worker {
        requirement: Box<ryeos_state::external_execution::admission::ExternalCandidateRequirement>,
    },
    Probe {
        archive_members: BTreeMap<
            String,
            ryeos_external_execution::restoration_verifier_delivery::ConsumerArchiveMember,
        >,
    },
}

impl PreparedRetainedConsumerVerifier {
    pub fn lane(&self) -> &PreparedConsumerLane {
        &self.lane
    }

    /// The Worker requirement; a probe delivery has none.
    pub fn requirement(
        &self,
    ) -> anyhow::Result<&ryeos_state::external_execution::admission::ExternalCandidateRequirement>
    {
        match &self.lane {
            PreparedConsumerLane::Worker { requirement } => Ok(requirement.as_ref()),
            PreparedConsumerLane::Probe { .. } => {
                bail!("probe delivery has no Worker requirement")
            }
        }
    }
    pub fn purpose(
        &self,
    ) -> &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose {
        &self.purpose
    }

    pub fn coordinate(&self) -> &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate{
        &self.coordinate
    }

    pub fn selection(&self) -> &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection{
        &self.selection
    }

    pub fn payload(&self) -> &lillux::InheritedDescriptorAuthority {
        &self.payload
    }
}

/// Restore exact verifier bytes from the accepted purpose, never from current
/// installed Bundle paths. Current protected profile/root authentication is
/// still required; historical byte verification does not authorize contact.
pub fn prepare_retained_consumer_verifier(
    state: &AppState,
    context: &HandlerContext,
    coordinate: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    qualification_operation_id: &str,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
) -> anyhow::Result<PreparedRetainedConsumerVerifier> {
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let admitted = authenticate_consumer_root(
        state,
        &authority,
        &guard,
        limits,
        context,
        coordinate,
        qualification_operation_id,
    )?;
    restore_admitted_consumer_verifier(state, &authority, &guard, admitted)
}

/// Prepare inert delivery custody for the actual invoking verifier. This does
/// not impersonate an operator or reserve provider contact. Subsequent journal
/// admissions must independently authenticate and gate the live callback.
pub fn prepare_retained_consumer_verifier_for_callback(
    state: &AppState,
    token: &str,
    coordinate: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    qualification_operation_id: &str,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
) -> anyhow::Result<PreparedRetainedConsumerVerifier> {
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let admitted = execution_evidence::authenticate_consumer_callback_root(
        state,
        &authority,
        &guard,
        limits,
        token,
        "runtime.consumer_verification_inputs",
        coordinate,
        qualification_operation_id,
    )?;
    restore_admitted_consumer_verifier(state, &authority, &guard, admitted)
}

/// Read-only record inputs for the admitted product-edge verifier. Executable
/// descriptors, credentials and contact permissions are deliberately absent.
#[derive(Serialize)]
pub struct ConsumerVerificationInputs {
    pub purpose: ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    pub coordinate: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    pub selection: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection,
    pub requirement: ryeos_state::external_execution::admission::ExternalCandidateRequirement,
}

/// The inputs callback answers in the lane the signed policy selects. A probe
/// answer is the exact daemon-authored probe record the guest verifier is
/// delivered; it carries no Worker requirement.
#[derive(Serialize)]
#[serde(untagged)]
pub enum ConsumerVerificationInputsResponse {
    Worker(Box<ConsumerVerificationInputs>),
    Probe(
        Box<ryeos_state::external_content::qualification_consumer_record::RemoteProbeInputRecord>,
    ),
}

/// Refuse a Worker-lane read of a probe use. The Worker requirement is
/// reproduced from retained Worker bytes that a probe purpose does not have.
fn require_worker_use(
    remote_use: &ryeos_state::external_content::qualification_purpose::QualificationRemoteUse<'_>,
) -> anyhow::Result<()> {
    use ryeos_state::external_content::qualification_purpose::QualificationRemoteUse;
    match remote_use {
        QualificationRemoteUse::Worker { .. } => Ok(()),
        QualificationRemoteUse::Probe { .. } => {
            bail!("Worker consumer inputs refuse a remote probe purpose")
        }
    }
}

/// Refuse a probe-lane read of a Worker use, and return the signed probe
/// input a probe use is bound to.
fn require_probe_use<'a>(
    remote_use: ryeos_state::external_content::qualification_purpose::QualificationRemoteUse<'a>,
) -> anyhow::Result<&'a serde_json::Value> {
    use ryeos_state::external_content::qualification_purpose::QualificationRemoteUse;
    match remote_use {
        QualificationRemoteUse::Probe { input } => Ok(input),
        QualificationRemoteUse::Worker { .. } => {
            bail!("remote probe inputs refuse a Worker consumer purpose")
        }
    }
}

/// Build the probe record from the admitted purpose and the daemon-retained
/// owner measurement. The prerequisite is never read from the verifier.
fn probe_input_record(
    purpose: &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    coordinate: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerificationCoordinate,
    selection: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection,
    prerequisite: &ryeos_external_execution_contract::restored_runtime_measurement::RestoredOwnerMeasurement,
) -> anyhow::Result<
    ryeos_state::external_content::qualification_consumer_record::RemoteProbeInputRecord,
> {
    use ryeos_state::external_content::qualification_consumer_record::{
        REMOTE_PROBE_INPUT_RECORD_SCHEMA, RemoteProbeInputRecord,
    };
    let input = require_probe_use(purpose.remote_use(&coordinate.scenario_id)?)?;
    let record = RemoteProbeInputRecord {
        schema: REMOTE_PROBE_INPUT_RECORD_SCHEMA.into(),
        purpose: purpose.clone(),
        coordinate: coordinate.clone(),
        selection: selection.clone(),
        prerequisite: prerequisite.clone(),
        scenario_input: input.clone(),
    };
    record.validate()?;
    Ok(record)
}

/// The exact probe record the daemon would deliver for a retained root, used by
/// the start callback to compare against what the verifier submitted.
pub fn derive_probe_input_for_callback(
    state: &AppState,
    prepared: &PreparedRetainedConsumerVerifier,
) -> anyhow::Result<
    ryeos_state::external_content::qualification_consumer_record::RemoteProbeInputRecord,
> {
    let coordinate = prepared.coordinate();
    let prerequisite = state
        .state_store
        .restored_verifier_attempt(&coordinate.prerequisite_measurement_attempt_id)?
        .context("probe prerequisite measurement attempt is absent")?;
    let measurement = prerequisite
        .observation
        .as_ref()
        .context("probe prerequisite measurement observation is absent")?
        .owner_measurement()?;
    if measurement.digest()? != coordinate.prerequisite_measurement_observation_digest
        || measurement.contact_deadline_exceeded
    {
        bail!("probe prerequisite differs from the coordinate's timely owner measurement");
    }
    probe_input_record(
        prepared.purpose(),
        coordinate,
        prepared.selection(),
        &measurement.measurement,
    )
}

pub fn consumer_verification_inputs_for_callback(
    state: &AppState,
    token: &str,
    thread_id: &str,
    requested: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerVerificationScenarioSelection,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
) -> anyhow::Result<ConsumerVerificationInputsResponse> {
    use crate::runtime_db::restored_verifier_attempt::RestoredVerifierAttemptPhase;
    use ryeos_external_execution_contract::restored_runtime_measurement::{
        ConsumerRuntimeVerificationCoordinate, RemoteVerificationPurpose,
    };
    requested.validate()?;
    let cap = state
        .callback_tokens
        .validate_token_and_thread(token, thread_id)?;
    let grant = cap
        .remote_consumer_grant
        .as_ref()
        .context("consumer inputs have no admitted remote purpose")?;
    grant.validate()?;
    let purpose = &grant.purpose;
    let invocation = purpose
        .consumer_invocation
        .as_ref()
        .context("consumer inputs have no sealed occurrence invocation")?;
    invocation.validate()?;
    if requested.scenario_id != invocation.scenario_id {
        bail!("consumer inputs changed the sealed invocation scenario");
    }
    // Only the sealed purpose selects actual occurrence/measurement IDs.
    let requested = invocation;
    let source = purpose
        .remote_verifier_sources
        .get(&requested.scenario_id)
        .context("consumer inputs select no admitted signed scenario")?;
    let use_digest = purpose.remote_use(&requested.scenario_id)?.use_digest()?;
    let prerequisite = state
        .state_store
        .restored_verifier_attempt(&requested.prerequisite_measurement_attempt_id)?
        .context("consumer input measurement selector is absent")?;
    if prerequisite.phase != RestoredVerifierAttemptPhase::Observed
        || prerequisite.intent.qualification_operation_id != requested.qualification_operation_id
        || !matches!(
            prerequisite.intent.purpose,
            RemoteVerificationPurpose::OwnerMeasurement { .. }
        )
    {
        bail!(
            "consumer inputs require an observed owner measurement of the selected qualification"
        );
    }
    let measurement = prerequisite
        .observation
        .as_ref()
        .context("consumer input measurement observation is absent")?
        .owner_measurement()?;
    if measurement.contact_deadline_exceeded {
        bail!("consumer input measurement exceeded its original contact deadline");
    }
    // Dynamic root/capsule coordinates cannot be prelaunch parameters: the
    // capsule itself commits those parameters. Derive these facts exclusively
    // from the protected bearer and its authenticated retained measurement.
    let coordinate = ConsumerRuntimeVerificationCoordinate {
        schema: 1,
        accepted_root_id: grant.root_thread_id.clone(),
        accepted_capsule_hash: grant.admitted_capsule_hash.clone(),
        qualification_purpose_digest: canonical_value_digest(&serde_json::to_value(purpose)?)?,
        scenario_id: requested.scenario_id.clone(),
        scenario_source_digest: source.scenario_source_digest.clone(),
        subject_digest: canonical_value_digest(&serde_json::to_value(&purpose.subject)?)?,
        use_digest,
        prerequisite_measurement_attempt_id: prerequisite.intent.operation_id.clone(),
        prerequisite_measurement_observation_digest: measurement.digest()?,
    };
    requested.require_coordinate(&coordinate)?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let admitted = authenticate_consumer_callback_root(
        state,
        &authority,
        &guard,
        limits,
        token,
        "runtime.consumer_verification_inputs",
        &coordinate,
        &requested.qualification_operation_id,
    )?;
    let inputs = match purpose.remote_use(&requested.scenario_id)? {
        ryeos_state::external_content::qualification_purpose::QualificationRemoteUse::Worker {
            ..
        } => {
            let requirement = retained_consumer_requirement(
                &authority,
                &guard,
                admitted.purpose(),
                &requested.scenario_id,
            )?;
            ConsumerVerificationInputsResponse::Worker(Box::new(ConsumerVerificationInputs {
                purpose: admitted.purpose().clone(),
                coordinate: admitted.coordinate().clone(),
                selection: admitted.selection().clone(),
                requirement,
            }))
        }
        ryeos_state::external_content::qualification_purpose::QualificationRemoteUse::Probe {
            ..
        } => ConsumerVerificationInputsResponse::Probe(Box::new(probe_input_record(
            admitted.purpose(),
            admitted.coordinate(),
            admitted.selection(),
            &measurement.measurement,
        )?)),
    };
    // Transport ceiling, not the product-edge record's semantic allowance.
    if ryeos_external_execution_contract::canonical_json(&inputs)?.len() > 128 * 1024 {
        bail!("consumer verification inputs exceed callback response ceiling");
    }
    // Only an inert response may escape. Contact eligibility is rechecked by
    // the reservation transaction; expiry/revocation still gate this read.
    state
        .state_store
        .disclose_to_current_consumer_callback(&admitted, inputs)
}

/// Capture the signed archive members from the installed Bundle and require
/// each to be exactly the bytes the retained source recorded. Members are not
/// retained in CAS: delivery needs the installed Bundle to still match.
fn capture_probe_archive_members(
    state: &AppState,
    source: &ryeos_state::external_content::products::qualification::remote_verifier_source::QualificationRemoteVerifierSource,
) -> anyhow::Result<
    BTreeMap<
        String,
        ryeos_external_execution::restoration_verifier_delivery::ConsumerArchiveMember,
    >,
> {
    let selection = &source.selection;
    let bundle_name = selection
        .binary_ref
        .strip_prefix("bin:")
        .and_then(|path| path.split_once('/'))
        .map(|(bundle, _)| bundle)
        .context("retained probe verifier has no Bundle selection")?;
    let bundle_root = state
        .engine
        .registered_bundle_root(bundle_name)
        .context("retained probe verifier Bundle has no admitted root")?;
    let mut members = BTreeMap::new();
    for name in selection.archive_members.keys() {
        let member_ref = selection.archive_member_payload_ref(name)?;
        let captured = ryeos_engine::binary_resolver::capture_bundle_payload_for_target(
            &member_ref, &selection.guest_target_triple, bundle_root,
            &state.engine.node_trust_store,
            ryeos_external_execution_contract::restored_runtime_measurement::MAX_RESTORATION_VERIFIER_BYTES,
        )?;
        let retained = source
            .archive_member_digests
            .get(name)
            .context("retained probe verifier has no digest for an archive member")?;
        if &captured.identity.content_hash != retained
            || captured.identity.signer_fingerprint != source.executor.signer_fingerprint
            || captured.identity.target_triple != selection.guest_target_triple
            || captured.source_proof.selected_item_ref != member_ref
            || captured.bytes == 0
        {
            bail!("installed archive member differs from the retained signed source");
        }
        members.insert(
            name.clone(),
            ryeos_external_execution::restoration_verifier_delivery::ConsumerArchiveMember {
                bytes: captured.bytes,
                sha256: captured.identity.content_hash.clone(),
                descriptor: captured.authority().clone(),
            },
        );
    }
    Ok(members)
}

fn restore_admitted_consumer_verifier(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    admitted: AuthenticatedConsumerRoot,
) -> anyhow::Result<PreparedRetainedConsumerVerifier> {
    use ryeos_state::external_content::qualification_purpose::QualificationRemoteUse;
    let coordinate = admitted.coordinate();
    let view = admitted.purpose().execution_view()?;
    let source = view
        .remote_verifier_source(&coordinate.scenario_id)
        .context("accepted consumer root retains no verifier source")?;
    if source.scenario_source_digest != admitted.selection().scenario_source_digest
        || source.executor.payload_blob_hash != admitted.selection().verifier_artifact_hash
    {
        bail!("retained consumer source differs from protected verifier selection");
    }
    let bytes = retained_verifier::authenticate_retained_verifier_bytes(
        &authority.cas_store()?,
        &view,
        &coordinate.scenario_id,
    )?;
    authority.ensure_guard(guard)?;
    // Foreign-target executable bytes remain sealed data on the controller.
    // No local execution capability or mutable path is introduced.
    let payload =
        lillux::sealed_memfd(c"retained-consumer-verifier", &bytes).map_err(anyhow::Error::msg)?;
    let lane = match admitted.purpose().remote_use(&coordinate.scenario_id)? {
        QualificationRemoteUse::Worker { .. } => PreparedConsumerLane::Worker {
            requirement: Box::new(retained_consumer_requirement(
                authority,
                guard,
                admitted.purpose(),
                &coordinate.scenario_id,
            )?),
        },
        QualificationRemoteUse::Probe { .. } => PreparedConsumerLane::Probe {
            archive_members: capture_probe_archive_members(state, source)?,
        },
    };
    Ok(PreparedRetainedConsumerVerifier {
        purpose: admitted.purpose().clone(),
        coordinate: admitted.coordinate().clone(),
        selection: admitted.selection().clone(),
        lane,
        payload,
    })
}

/// Reproduce the admitted consumer recipe from exact retained Worker bytes.
/// The enclosing purpose has already been authenticated by its born root.
/// No current Bundle lookup, caller profile or executable permission is used.
fn retained_consumer_requirement(
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    purpose: &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    scenario_id: &str,
) -> anyhow::Result<ryeos_state::external_execution::admission::ExternalCandidateRequirement> {
    require_worker_use(&purpose.remote_use(scenario_id)?)?;
    let content = purpose
        .consumer_content
        .as_ref()
        .context("consumer purpose has no retained content")?;
    let definitions = purpose
        .consumer_definitions
        .as_ref()
        .context("consumer purpose has no retained definitions")?;
    let context = purpose
        .policy_source
        .policy
        .consumer_execution_context
        .as_ref()
        .context("consumer purpose has no signed execution context")?;
    content.validate_for(context, definitions)?;
    let (profile, owner) =
        crate::source_closure_admission::compile_retained_structured_worker_profile(
            authority,
            guard,
            &content.worker_source,
        )?;
    if profile.profile_hash != content.worker_profile_hash
        || owner.canonical_ref != definitions.worker.canonical_ref
        || owner.root_raw_content_digest != definitions.worker.raw_content_digest
        || owner.signer_fingerprint != definitions.worker.publisher_fingerprint
    {
        bail!("retained consumer Worker profile or owner differs from accepted definitions");
    }
    let requirement = profile
        .external_candidate_requirement()?
        .context("retained consumer Worker has no external candidate requirement")?;
    if requirement.runtime_product_declaration_id != content.runtime_realization.id
        || requirement.runtime_product_declaration_id
            != content.runtime_member.product_declaration_id
        || requirement.runtime_recipe.executable_relative_path
            != content.runtime_member.relative_path
    {
        bail!("retained consumer requirement differs from admitted runtime member");
    }
    let realizations = ExternalContentRealizationSet::new(
        content
            .worker_literals
            .iter()
            .chain(content.environment_realizations.iter())
            .chain(std::iter::once(&content.runtime_realization))
            .cloned()
            .collect(),
    )?;
    let reproduced = ryeos_state::external_execution::admission::ExternalCandidateQualificationUse::from_admitted_inputs(
        &requirement, &profile, &content.worker_source, &realizations,
        &content.executable_search, &content.process_environment,
    )?;
    if content.qualification_use.as_ref() != Some(&reproduced) {
        bail!("retained consumer requirement differs from complete admitted use");
    }
    reproduced.require_qualified_use(&purpose.policy_source.policy.verifier_parameters)?;
    Ok(requirement)
}

/// Exact current preflight data, not a remote-contact or publication grant.
/// The accepted-root owner must retain the payload and its complete source
/// proof before transfer; recovery must use that retained closure, not resolve
/// replacement Bundle bytes through this fresh-work helper.
pub struct PreparedRemoteConsumerVerifier {
    source_resolutions: BTreeMap<String, ryeos_engine::resolution::RetainedResolutionOutput>,
    pub scenario_source_digest: String,
    /// Absent for a Worker-less probe scenario, which re-runs no producer.
    pub producer_source: Option<ProductProducerRecipeSourceIdentity>,
    pub payload: ryeos_engine::binary_resolver::CapturedBundlePayload,
    /// Extra executables the signed selection ships beside the verifier,
    /// captured from the same signed Bundle in the same checked generation.
    pub archive_members: BTreeMap<String, ryeos_engine::binary_resolver::CapturedBundlePayload>,
    /// Verified envelopes captured with the payload, never reopened from
    /// diagnostic source paths during later publication or recovery.
    pub signed_sources: Vec<ryeos_engine::engine::CapturedSignedBundleItemSource>,
    pub signed_bundle_manifests: Vec<ryeos_engine::plan_builder::CapturedSignedBundleManifest>,
    pub historical_verifying_keys: BTreeMap<String, [u8; 32]>,
}

impl PreparedRemoteConsumerVerifier {
    /// Compare against the actual admitted node-profile selection before
    /// reservation or contact. Captured source is not placement authority.
    pub fn require_protected_selection(
        &self,
        selection: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection,
    ) -> anyhow::Result<()> {
        selection.validate()?;
        if selection.scenario_source_digest != self.scenario_source_digest
            || selection.verifier_artifact_hash != self.payload.identity.content_hash
        {
            bail!("remote consumer verifier differs from protected node selection");
        }
        Ok(())
    }

    /// Extend the accepted-root owner's existing stage. Current source is
    /// re-admitted before writes; every stored address must equal the captured
    /// identity. This neither publishes the stage nor grants remote contact.
    pub fn stage_in_publication(
        &self,
        state: &AppState,
        policy: &ProductQualificationPolicySource,
        scenario_id: &str,
        subject_manifest_hash: &str,
        publication: &mut ryeos_state::PendingCasPublication,
    ) -> anyhow::Result<ryeos_state::external_content::products::qualification::remote_verifier_source::QualificationRemoteVerifierSource>{
        state.engine.with_checked_bundle_generation(|generation| {
            let source = self.retained_identity(policy, scenario_id)?;
            let admitted_sources: BTreeMap<_, _> = self
                .producer_source
                .iter()
                .map(|source| (scenario_id.to_owned(), source.clone()))
                .collect();
            let current = prepare_remote_consumer_verifier_from_admitted_sources_in_generation(
                state, generation, policy, &admitted_sources, subject_manifest_hash, scenario_id,
            )?;
            if current.retained_identity(policy, scenario_id)? != source {
                bail!("remote verifier source changed before CAS staging");
            }
            drop(current);
            let authority = publication.authority().try_clone()?;
            let guard = authority.acquire_shared_guard()?;
            authority.ensure_guard(&guard)?;
            let _permit = state.write_barrier
                .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
                .map_err(|error| anyhow::anyhow!("cannot acquire verifier CAS write permit: {error}"))?;
            let cas = authority.cas_store()?;
            let stage = publication.staged_roots_mut();
            let proof = &self.payload.source_proof;
            let (payload, _) = self.payload.authority().read_regular_file_stable_bounded(
                ryeos_external_execution_contract::restored_runtime_measurement::MAX_RESTORATION_VERIFIER_BYTES,
            )?;
            if payload.len() as u64 != source.payload_bytes {
                bail!("captured remote verifier payload size changed before CAS staging");
            }
            let manifest_bytes = lillux::canonical_json(&proof.manifest_object)?;
            let policy_resolution = self.resolution_bytes(&policy.canonical_ref)?;
            let recipe_resolution = match &self.producer_source {
                Some(source) => Some(self.resolution_bytes(&source.canonical_ref)?),
                None => None,
            };
            let mut blobs: Vec<(&[u8], String)> = self.signed_sources.iter()
                .map(|item| (item.signed_bytes.as_slice(), lillux::sha256_hex(&item.signed_bytes)))
                .chain(self.signed_bundle_manifests.iter()
                    .map(|manifest| (manifest.signed_bytes.as_slice(), lillux::sha256_hex(&manifest.signed_bytes))))
                .collect();
            blobs.extend([
                (policy_resolution.as_bytes(), source.policy_resolution_blob_hash.clone()),
                (payload.as_slice(), source.executor.payload_blob_hash.clone()),
                (proof.signed_manifest_ref.as_slice(), source.executor.signed_manifest_ref_blob_hash.clone()),
                (manifest_bytes.as_bytes(), source.executor.manifest_object_blob_hash.clone()),
                (proof.signed_sidecar.as_slice(), source.executor.signed_sidecar_blob_hash.clone()),
            ]);
            if let (Some(recipe_resolution), Some(expected)) =
                (&recipe_resolution, &source.recipe_resolution_blob_hash)
            {
                blobs.push((recipe_resolution.as_bytes(), expected.clone()));
            }
            for (bytes, expected) in blobs {
                if stage.store_blob_admitted(&guard, &cas, bytes)? != expected {
                    bail!("remote verifier CAS blob differs from retained identity");
                }
            }
            if stage.store_object_admitted(&guard, &cas, &proof.item_source_object)?
                != source.executor.item_source_object_hash
            {
                bail!("remote verifier CAS ItemSource differs from retained identity");
            }
            authority.ensure_guard(&guard)?;
            Ok(source)
        })
    }

    /// Derive the typed owning identity from captured bytes, not installed
    /// paths. This projection still needs the existing pending publication to
    /// store/protect every referenced byte before the capsule can own it.
    pub fn retained_identity(
        &self,
        policy: &ProductQualificationPolicySource,
        scenario_id: &str,
    ) -> anyhow::Result<ryeos_state::external_content::products::qualification::remote_verifier_source::QualificationRemoteVerifierSource>{
        use base64::Engine as _;
        use ryeos_state::objects::{
            RetainedBundleExecutorSource, RetainedBundleSignerKey, RetainedSignatureEnvelope,
            RetainedSignedBundleItem, RetainedSignedBundleManifest,
        };
        let scenario = policy
            .policy
            .producer_scenarios
            .get(scenario_id)
            .context("captured remote verifier has no signed scenario")?;
        let selection = scenario
            .remote_verifier
            .as_ref()
            .context("captured remote verifier has no signed scenario selection")?;
        let bundle_name = selection
            .binary_ref
            .strip_prefix("bin:")
            .and_then(|path| path.split_once('/'))
            .map(|(bundle, _)| bundle)
            .context("captured remote verifier has no Bundle selection")?;
        let proof = &self.payload.source_proof;
        let manifest_bytes = lillux::canonical_json(&proof.manifest_object)?;
        let item_bytes = lillux::canonical_json(&proof.item_source_object)?;
        if lillux::sha256_hex(manifest_bytes.as_bytes()) != self.payload.identity.manifest_hash
            || lillux::sha256_hex(item_bytes.as_bytes()) != self.payload.identity.item_source_hash
        {
            bail!("captured remote verifier proof objects changed before retention");
        }
        let (payload_hash, payload_mode) =
            ryeos_engine::executor_resolution::verify_executor_item_source(
                &proof.item_source_object,
                &self.payload.identity.item_source_hash,
                &proof.selected_item_ref,
            )?;
        if payload_hash != self.payload.identity.content_hash {
            bail!("captured remote verifier ItemSource changed payload identity");
        }
        let mut signed_items = self
            .signed_sources
            .iter()
            .map(|item| {
                let ItemSourceRoot::Bundle { name } = &item.source_root else {
                    bail!("captured remote verifier source is not a Bundle item");
                };
                Ok(RetainedSignedBundleItem {
                    resolved_ref: item.resolved_ref.clone(),
                    bundle_name: name.clone(),
                    signer_fingerprint: item.signer_fingerprint.clone(),
                    signed_blob_hash: lillux::sha256_hex(&item.signed_bytes),
                    raw_content_digest: item.raw_content_digest.clone(),
                    signature_envelope: RetainedSignatureEnvelope {
                        prefix: item.signature_envelope.prefix.clone(),
                        suffix: item.signature_envelope.suffix.clone(),
                        after_shebang: item.signature_envelope.after_shebang,
                    },
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        signed_items.sort_by(|left, right| {
            (&left.resolved_ref, &left.bundle_name).cmp(&(&right.resolved_ref, &right.bundle_name))
        });
        let mut signed_bundle_manifests: Vec<_> = self
            .signed_bundle_manifests
            .iter()
            .map(|manifest| RetainedSignedBundleManifest {
                bundle_name: manifest.identity.name.clone(),
                signer_fingerprint: manifest.identity.signer_fingerprint.clone(),
                signed_blob_hash: lillux::sha256_hex(&manifest.signed_bytes),
                body_digest: manifest.identity.body_digest.clone(),
            })
            .collect();
        signed_bundle_manifests.sort_by(|left, right| left.bundle_name.cmp(&right.bundle_name));
        let policy_resolution_blob_hash =
            lillux::sha256_hex(self.resolution_bytes(&policy.canonical_ref)?.as_bytes());
        // A probe scenario names no recipe and so retains no recipe resolution.
        let recipe_resolution_blob_hash = match &self.producer_source {
            Some(source) => Some(lillux::sha256_hex(
                self.resolution_bytes(&source.canonical_ref)?.as_bytes(),
            )),
            None => None,
        };
        let mut archive_member_digests = BTreeMap::new();
        for (name, member) in &self.archive_members {
            if member.identity.signer_fingerprint != self.payload.identity.signer_fingerprint
                || member.identity.target_triple != self.payload.identity.target_triple
                || member.source_proof.selected_item_ref
                    != selection.archive_member_payload_ref(name)?
                || member.bytes == 0
            {
                bail!("captured archive member differs from its signed selection");
            }
            archive_member_digests.insert(name.clone(), member.identity.content_hash.clone());
        }
        let source = ryeos_state::external_content::products::qualification::remote_verifier_source::QualificationRemoteVerifierSource {
            policy_resolution_blob_hash,
            recipe_resolution_blob_hash,
            scenario_source_digest: self.scenario_source_digest.clone(), producer_source: self.producer_source.clone(),
            remote_probe_input: scenario.remote_probe_input.clone(),
            launch_shape: scenario
                .launch_shape
                .clone()
                .context("remote verifier scenario declares no launch shape")?,
            archive_member_digests,
            selection: selection.clone(), payload_bytes: self.payload.bytes, payload_mode,
            signed_items, signed_bundle_manifests,
            signer_keys: self.historical_verifying_keys.iter().map(|(fingerprint, key)| RetainedBundleSignerKey {
                signer_fingerprint: fingerprint.clone(), verifying_key: format!("ed25519:{}",
                    base64::engine::general_purpose::STANDARD.encode(key)),
            }).collect(),
            executor: RetainedBundleExecutorSource {
                bundle_name: bundle_name.into(), item_ref: proof.selected_item_ref.clone(),
                target_triple: self.payload.identity.target_triple.clone(),
                signer_fingerprint: self.payload.identity.signer_fingerprint.clone(),
                signed_manifest_ref_blob_hash: lillux::sha256_hex(&proof.signed_manifest_ref),
                manifest_object_blob_hash: self.payload.identity.manifest_hash.clone(),
                item_source_object_hash: self.payload.identity.item_source_hash.clone(),
                signed_sidecar_blob_hash: lillux::sha256_hex(&proof.signed_sidecar),
                payload_blob_hash: self.payload.identity.content_hash.clone(),
            },
        };
        source.validate_for(policy, scenario_id)?;
        Ok(source)
    }

    fn resolution_bytes(&self, reference: &str) -> anyhow::Result<String> {
        let retained = self
            .source_resolutions
            .get(reference)
            .context("captured verifier source has no retained resolution")?;
        let bytes = lillux::canonical_json(&serde_json::to_value(retained)?)?;
        if bytes.len() > 4 * 1024 * 1024 {
            bail!("retained verifier resolution exceeds its byte bound");
        }
        Ok(bytes)
    }
}

/// Resolve the independently selected guest verifier below the existing
/// admitted qualification purpose. The producer executable is never used as
/// a verifier fallback, and all source reads share one checked generation.
pub fn prepare_remote_consumer_verifier_for_purpose(
    state: &AppState,
    purpose: &ryeos_state::external_content::qualification_execution::QualificationExecutionPurposeView<'_>,
    scenario_id: &str,
    protected_selection: &ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection,
) -> anyhow::Result<PreparedRemoteConsumerVerifier> {
    state.engine.with_checked_bundle_generation(|generation| {
        require_admitted_purpose_generation(purpose, generation)?;
        // A probe scenario pins no producer, so there is no recipe to recheck.
        if purpose
            .policy_source()
            .policy
            .producer_scenarios
            .get(scenario_id)
            .is_some_and(|scenario| scenario.recipe_ref.is_some())
        {
            resolve_current_bundle_producer_recipe_for_purpose_in_generation(
                state,
                generation,
                purpose,
                scenario_id,
            )?;
        }
        let prepared = prepare_remote_consumer_verifier_from_admitted_sources_in_generation(
            state,
            generation,
            purpose.policy_source(),
            purpose.producer_recipe_sources(),
            purpose.subject_manifest_hash(),
            scenario_id,
        )?;
        let retained = purpose
            .remote_verifier_source(scenario_id)
            .context("accepted qualification purpose retains no remote verifier source")?;
        if prepared.retained_identity(purpose.policy_source(), scenario_id)? != *retained {
            bail!("remote verifier source differs from accepted qualification purpose");
        }
        prepared.require_protected_selection(protected_selection)?;
        Ok(prepared)
    })
}

/// Capture before final purpose construction from already-authenticated source
/// inputs. This avoids constructing an invalid provisional purpose whose
/// required artifact closure has not yet been staged. No contact is granted.
pub fn prepare_remote_consumer_verifier_from_admitted_sources(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    producer_sources: &BTreeMap<String, ProductProducerRecipeSourceIdentity>,
    subject_manifest_hash: &str,
    scenario_id: &str,
) -> anyhow::Result<PreparedRemoteConsumerVerifier> {
    state.engine.with_checked_bundle_generation(|generation| {
        prepare_remote_consumer_verifier_from_admitted_sources_in_generation(
            state,
            generation,
            policy_source,
            producer_sources,
            subject_manifest_hash,
            scenario_id,
        )
    })
}

/// Which delivery a remote scenario's launch builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RemoteVerifierLane {
    /// Accepted input record, verifier and the retained products.
    Worker,
    /// Accepted probe record, verifier and the signed archive members.
    Probe,
}

/// What a remote scenario's launch will compare against the installed
/// protected verifier selection, plus the exact bytes the signed selection
/// ships.
pub(super) struct RemoteVerifierFacts {
    pub lane: RemoteVerifierLane,
    pub scenario_source_digest: String,
    pub verifier_artifact_hash: String,
    pub verifier_bytes: u64,
    /// Signed extra executables by archive name; shipped only in the probe lane.
    pub archive_members: BTreeMap<String, u64>,
}

/// Most scenarios a snapshot qualification binding can select a verifier for.
const MAX_CONSUMER_VERIFIER_SCENARIOS: usize = 8;

/// Resolve, in one checked generation and through the launch's own
/// preparation, every scenario of the policy that selects an independent
/// remote verifier: Worker scenarios (with a consumer Worker request) and
/// probe scenarios (with a probe input). A scenario whose sources cannot be
/// resolved refuses the whole call, naming the scenario.
pub(super) fn remote_verifier_facts(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    subject_manifest_hash: &str,
) -> anyhow::Result<BTreeMap<String, RemoteVerifierFacts>> {
    let selecting = policy_source
        .policy
        .producer_scenarios
        .values()
        .filter(|scenario| scenario.remote_verifier.is_some())
        .count();
    if selecting > MAX_CONSUMER_VERIFIER_SCENARIOS {
        bail!(
            "qualification policy {} selects a remote verifier in {selecting} scenarios; a snapshot qualification binding admits at most {MAX_CONSUMER_VERIFIER_SCENARIOS}",
            policy_source.canonical_ref
        );
    }
    state.engine.with_checked_bundle_generation(|generation| {
        let mut facts = BTreeMap::new();
        for (scenario_id, scenario) in &policy_source.policy.producer_scenarios {
            if scenario.remote_verifier.is_none() {
                continue;
            }
            let lane = if scenario.consumer_worker_request.is_some() {
                RemoteVerifierLane::Worker
            } else if scenario.remote_probe_input.is_some() {
                RemoteVerifierLane::Probe
            } else {
                bail!(
                    "remote scenario {scenario_id} has neither a consumer Worker request nor a probe input"
                );
            };
            let resolve = || -> anyhow::Result<RemoteVerifierFacts> {
                let sources = match scenario.recipe_ref.as_deref() {
                    Some(recipe_ref) => BTreeMap::from([(
                        scenario_id.clone(),
                        resolve_bundle_producer_recipe_in_generation(generation, recipe_ref)?
                            .source_identity()?,
                    )]),
                    None => BTreeMap::new(),
                };
                let prepared = prepare_remote_consumer_verifier_from_admitted_sources_in_generation(
                    state,
                    generation,
                    policy_source,
                    &sources,
                    subject_manifest_hash,
                    scenario_id,
                )?;
                Ok(RemoteVerifierFacts {
                    lane,
                    scenario_source_digest: prepared.scenario_source_digest.clone(),
                    verifier_artifact_hash: prepared.payload.identity.content_hash.clone(),
                    verifier_bytes: prepared.payload.bytes,
                    archive_members: prepared
                        .archive_members
                        .iter()
                        .map(|(name, member)| (name.clone(), member.bytes))
                        .collect(),
                })
            };
            facts.insert(
                scenario_id.clone(),
                resolve().with_context(|| {
                    format!("remote scenario {scenario_id} sources cannot be resolved")
                })?,
            );
        }
        Ok(facts)
    })
}

fn prepare_remote_consumer_verifier_from_admitted_sources_in_generation(
    state: &AppState,
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    policy_source: &ProductQualificationPolicySource,
    producer_sources: &BTreeMap<String, ProductProducerRecipeSourceIdentity>,
    subject_manifest_hash: &str,
    scenario_id: &str,
) -> anyhow::Result<PreparedRemoteConsumerVerifier> {
    policy_source.validate()?;
    require_canonical_hash("remote verifier subject manifest", subject_manifest_hash)?;
    let current_policy = resolve_current_bundle_qualification_policy_in_generation(
        generation,
        &policy_source.canonical_ref,
    )?;
    if current_policy != *policy_source {
        bail!("remote verifier policy changed before source capture");
    }
    let scenario = policy_source
        .policy
        .producer_scenarios
        .get(scenario_id)
        .context("remote consumer verifier scenario was not admitted")?;
    let producer_source = match scenario.recipe_ref.as_deref() {
        Some(recipe_ref) => {
            let current = resolve_bundle_producer_recipe_in_generation(generation, recipe_ref)?;
            require_direct_consumer_target(policy_source, &current, subject_manifest_hash)?;
            let producer_source = current.source_identity()?;
            // Signed content only: a retained purpose re-verifies after a restart, and the
            // launch entry points check the admitted generation separately.
            if producer_sources
                .get(scenario_id)
                .map(|source| source.content_identity())
                != Some(producer_source.content_identity())
            {
                bail!("remote verifier producer source changed before capture");
            }
            Some(producer_source)
        }
        None => {
            if producer_sources.contains_key(scenario_id) {
                bail!("remote probe scenario cannot pin a producer source");
            }
            None
        }
    };
    let scenario_source_digest =
        scenario.remote_verifier_source_digest(producer_source.as_ref())?;
    // A probe's executor is published by the signed policy's own publisher.
    let expected_publisher = producer_source
        .as_ref()
        .map(|source| source.publisher_fingerprint.as_str())
        .unwrap_or(policy_source.publisher_fingerprint.as_str());
    let selection = scenario
        .remote_verifier
        .as_ref()
        .context("remote consumer scenario selects no independent verifier")?;
    let bundle_name = selection
        .binary_ref
        .strip_prefix("bin:")
        .and_then(|path| path.split_once('/'))
        .map(|(bundle, _)| bundle)
        .context("remote verifier has no exact Bundle namespace")?;
    let bundle_root = state
        .engine
        .registered_bundle_root(bundle_name)
        .context("remote verifier Bundle has no admitted root")?;
    let payload_ref = selection.bundle_payload_ref()?;
    let payload = ryeos_engine::binary_resolver::capture_bundle_payload_for_target(
        &payload_ref, &selection.guest_target_triple, bundle_root,
        &state.engine.node_trust_store,
        ryeos_external_execution_contract::restored_runtime_measurement::MAX_RESTORATION_VERIFIER_BYTES,
    )?;
    if payload.identity.signer_fingerprint != expected_publisher
        || payload.identity.target_triple != selection.guest_target_triple
        || payload.source_proof.selected_item_ref != payload_ref
        || payload.bytes == 0
    {
        bail!("remote verifier payload differs from signed source selection");
    }
    let mut archive_members = BTreeMap::new();
    for name in selection.archive_members.keys() {
        let member_ref = selection.archive_member_payload_ref(name)?;
        let member = ryeos_engine::binary_resolver::capture_bundle_payload_for_target(
            &member_ref, &selection.guest_target_triple, bundle_root,
            &state.engine.node_trust_store,
            ryeos_external_execution_contract::restored_runtime_measurement::MAX_RESTORATION_VERIFIER_BYTES,
        )?;
        if member.identity.signer_fingerprint != payload.identity.signer_fingerprint
            || member.identity.target_triple != selection.guest_target_triple
            || member.source_proof.selected_item_ref != member_ref
            || member.bytes == 0
        {
            bail!("remote verifier archive member differs from signed source selection");
        }
        archive_members.insert(name.clone(), member);
    }
    let mut signed_sources = BTreeMap::new();
    let mut source_resolutions = BTreeMap::new();
    let mut definitions = vec![(
        &policy_source.canonical_ref,
        &policy_source.raw_content_digest,
        &policy_source.effective_definition_digest,
        &policy_source.publisher_fingerprint,
    )];
    if let Some(source) = &producer_source {
        definitions.push((
            &source.canonical_ref,
            &source.raw_content_digest,
            &source.effective_definition_digest,
            &source.publisher_fingerprint,
        ));
    }
    for (reference, raw, effective, publisher) in definitions {
        let resolution =
            resolve_consumer_definition_in_generation(generation, reference, "config")?;
        let identity = consumer_definition_identity(&resolution)?;
        if identity.raw_content_digest != *raw
            || identity.effective_definition_digest != *effective
            || identity.publisher_fingerprint != *publisher
        {
            bail!("remote verifier signed source changed before capture");
        }
        for source in generation.capture_verified_signed_bundle_sources(&resolution)? {
            if let Some(previous) = signed_sources.get(&source.resolved_ref) {
                let previous: &ryeos_engine::engine::CapturedSignedBundleItemSource = previous;
                if previous.signed_bytes != source.signed_bytes
                    || previous.raw_content_digest != source.raw_content_digest
                    || previous.source_root != source.source_root
                    || previous.signer_fingerprint != source.signer_fingerprint
                {
                    bail!("remote verifier source closures conflict");
                }
            } else {
                signed_sources.insert(source.resolved_ref.clone(), source);
            }
        }
        source_resolutions.insert(
            reference.clone(),
            ryeos_engine::resolution::RetainedResolutionOutput::capture(&resolution),
        );
    }
    let signed_sources: Vec<_> = signed_sources.into_values().collect();
    if signed_sources.is_empty()
        || signed_sources.len() > 32
        || signed_sources
            .iter()
            .try_fold(0usize, |total, source| {
                total.checked_add(source.signed_bytes.len())
            })
            .is_none_or(|bytes| bytes > 4 * 1024 * 1024)
    {
        bail!("remote verifier signed source closure exceeds its bound");
    }
    let signed_bundle_manifests =
        generation.capture_verified_source_bundle_manifests(&signed_sources)?;
    if !signed_bundle_manifests.iter().any(|manifest| {
        manifest.identity.name == bundle_name
            && manifest.identity.signer_fingerprint == payload.identity.signer_fingerprint
    }) {
        bail!("remote verifier payload Bundle is absent from signed source closure");
    }
    let fingerprints: std::collections::BTreeSet<_> = signed_sources
        .iter()
        .map(|source| source.signer_fingerprint.clone())
        .chain(
            signed_bundle_manifests
                .iter()
                .map(|manifest| manifest.identity.signer_fingerprint.clone()),
        )
        .chain(std::iter::once(payload.identity.signer_fingerprint.clone()))
        .collect();
    let historical_verifying_keys = fingerprints
        .into_iter()
        .map(|fingerprint| {
            let key = state
                .engine
                .node_trust_store
                .get(&fingerprint)
                .context("remote verifier captured signer has no checked public verifier")?;
            if key.fingerprint != fingerprint
                || lillux::crypto::fingerprint(&key.verifying_key) != fingerprint
            {
                bail!("remote verifier public verifier differs from captured signer");
            }
            Ok((
                fingerprint,
                key.verifying_key.raw_bytes().try_into().unwrap(),
            ))
        })
        .collect::<anyhow::Result<BTreeMap<_, _>>>()?;
    Ok(PreparedRemoteConsumerVerifier {
        source_resolutions,
        scenario_source_digest,
        producer_source,
        payload,
        archive_members,
        signed_sources,
        signed_bundle_manifests,
        historical_verifying_keys,
    })
}

/// Borrow the producer's input exclusively from the accepted verifier root.
/// Operational SQLite coordinates locate the CAS capsule, but neither caller
/// text nor a fresh policy resolution can supply or modify these bytes.
pub fn admitted_root_producer_stdin(
    state: &AppState,
    root_thread_id: &str,
    purpose: &ryeos_state::external_content::qualification_execution::QualificationExecutionPurposeView<'_>,
) -> anyhow::Result<String> {
    let (chain_root_id, _, capsule) = state
        .state_store
        .admitted_launch_capsule_with_coordinates(root_thread_id)?
        .context("qualification root has no admitted launch capsule")?;
    if chain_root_id != root_thread_id {
        bail!("producer input requires the exact accepted verifier root");
    }
    let sealed = crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
        &capsule,
    )?;
    sealed.admitted_qualification_producer_stdin(purpose)
}

/// Called at the accepted-root cut, before purpose sealing or verifier spawn.
/// Resolve every finite scenario under one checked Bundle generation because
/// the verifier chooses its scenario only after root admission.
pub fn resolve_current_bundle_producer_recipes_for_policy(
    state: &AppState,
    policy_source: &ProductQualificationPolicySource,
    subject_manifest_hash: &str,
) -> anyhow::Result<BTreeMap<String, ProductProducerRecipeSourceIdentity>> {
    policy_source.validate()?;
    require_canonical_hash("qualification subject manifest", subject_manifest_hash)?;
    state.engine.with_checked_bundle_generation(|generation| {
        let current = resolve_current_bundle_qualification_policy_in_generation(
            generation,
            &policy_source.canonical_ref,
        )?;
        if current != *policy_source {
            bail!("qualification producer policy changed before root admission");
        }
        let mut sources = BTreeMap::new();
        for (scenario_id, scenario) in &current.policy.producer_scenarios {
            // A probe scenario re-runs no producer, so it pins no recipe.
            let Some(recipe_ref) = scenario.recipe_ref.as_deref() else {
                continue;
            };
            let recipe = resolve_bundle_producer_recipe_in_generation(generation, recipe_ref)?;
            require_direct_consumer_target(&current, &recipe, subject_manifest_hash)?;
            state
                .node_policy
                .require::<NodeExecutionAdmissionPolicy>()?
                .admit_producer_bounds(&recipe.recipe.bounds)?;
            sources.insert(scenario_id.clone(), recipe.source_identity()?);
        }
        Ok(sources)
    })
}

/// A qualification that promises a consumer runtime must execute the signed
/// subject member itself. Running the verifier as the scoped target can still
/// qualify verifier-only policies, but cannot establish consumer parity.
fn require_direct_consumer_target(
    policy: &ProductQualificationPolicySource,
    recipe: &CurrentBundleProducerRecipe,
    subject_manifest_hash: &str,
) -> anyhow::Result<()> {
    if policy.policy.consumer_execution_context.is_some() {
        match &recipe.recipe.executable_source {
            ProducerExecutableSource::AdmittedRealizationMember {
                realization_id,
                manifest_hash,
                ..
            } if realization_id == &policy.policy.subject_declaration_id
                && manifest_hash == subject_manifest_hash => {}
            _ => bail!(
                "consumer runtime qualification requires the exact admitted subject executable"
            ),
        }
    }
    Ok(())
}

fn resolve_bundle_producer_recipe_in_generation(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    recipe_ref: &str,
) -> anyhow::Result<CurrentBundleProducerRecipe> {
    let resolution = resolve_consumer_definition_in_generation(generation, recipe_ref, "config")?;
    let recipe = ryeos_state::external_content::products::producer_recipe::ProductProducerRecipe::from_value(
        resolution
            .composed
            .composed
            .get(PRODUCER_RECIPE_FIELD)
            .context("producer Config has no product_producer_recipe")?
            .clone(),
    )?;
    Ok(CurrentBundleProducerRecipe {
        bundle_generation_identity: generation.request_engine_generation_identity().to_owned(),
        canonical_ref: resolution.root.resolved_ref.clone(),
        raw_content_digest: resolution.root.raw_content_digest.clone(),
        effective_definition_digest: resolution
            .effective_definition_digest()?
            .as_str()
            .to_owned(),
        publisher_fingerprint: resolution
            .root
            .signer_fingerprint
            .clone()
            .context("trusted producer recipe has no publisher")?,
        recipe,
    })
}

/// The full signed source coordinate accompanies the parsed launch contract;
/// a recipe digest alone cannot distinguish source or bundle-generation drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentBundleProducerRecipe {
    pub bundle_generation_identity: String,
    pub canonical_ref: String,
    pub raw_content_digest: String,
    pub effective_definition_digest: String,
    pub publisher_fingerprint: String,
    pub recipe: ryeos_state::external_content::products::producer_recipe::ProductProducerRecipe,
}

impl CurrentBundleProducerRecipe {
    pub fn source_identity(&self) -> anyhow::Result<ProductProducerRecipeSourceIdentity> {
        let source = ProductProducerRecipeSourceIdentity {
            bundle_generation_identity: self.bundle_generation_identity.clone(),
            canonical_ref: self.canonical_ref.clone(),
            raw_content_digest: self.raw_content_digest.clone(),
            effective_definition_digest: self.effective_definition_digest.clone(),
            publisher_fingerprint: self.publisher_fingerprint.clone(),
            recipe_digest: self.recipe.digest()?,
        };
        source.validate()?;
        Ok(source)
    }
}

/// Re-resolve the exact current verifier from its signed Bundle source.
/// Retained root selections are application-authenticated before this helper;
/// this owner rechecks their common current D0, current binding heads and full
/// manifest closures before deriving D1 and the realized D2 identity, and
/// refuses it `qualification_stale` unless it is the verifier the capsule
/// admitted (`require_current_verifier_artifact`).
///
/// Callers must not hold a CAS guard: the sealed capsule is read in its own
/// guarded segment and resolution then runs unguarded.
pub(super) fn resolve_current_bundle_verifier_identity_for_evidence(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    _limits: ryeos_state::object_closure::ObjectClosureLimits,
    context: &HandlerContext,
    verifier_ref: &str,
    verifier_parameters: &serde_json::Value,
    evidence: &ProductQualificationEvidence,
    project_context_resolver: Option<&dyn QualificationProjectContextResolver>,
) -> anyhow::Result<CurrentBundleVerifierIdentity> {
    evidence.validate()?;
    require_unguarded_resolution("current qualification verifier resolution")?;
    let capsule = with_state_guard(authority, |_guard| {
        ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(
            ryeos_state::object_closure::load_exact_capsule_object_with_cas(
                &authority.cas_store()?,
                &evidence.verifier.admitted_launch_capsule_hash,
            )?,
        )
    })?;
    let sealed = crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
        &capsule,
    )?;
    let purpose = sealed
        .qualification_purpose()
        .context("qualification evidence verifier has no sealed purpose")?;
    let (witness_hash, witness_source, _) = purpose.subject.captured_product()?;
    if purpose.consumer_content != evidence.consumer_content
        || witness_hash != evidence.product_witness_hash
        || witness_source != &evidence.witness_source
        || purpose.policy_source != evidence.policy_source
    {
        bail!("qualification evidence differs from sealed verifier purpose");
    }
    let admitted_resolution = sealed.admitted_effective_resolution()?;
    if sealed.item_ref() != evidence.verifier.canonical_ref
        || sealed.effective_definition_digest().as_str()
            != evidence.verifier.effective_definition_digest
        || sealed.admitted_parameters_digest()? != evidence.verifier.admitted_parameters_digest
        || capsule.launch_authority_digest()? != evidence.verifier.launch_authority_digest
        || capsule.artifact_identity != evidence.verifier.artifact_identity
    {
        bail!("qualification evidence contradicts its admitted verifier capsule");
    }
    let (_, retained_selections) = retained_verifier_root_selections(
        sealed.product_selections(),
        admitted_resolution,
        &evidence.policy_source.policy.subject_declaration_id,
    )?;
    if retained_selections != evidence.verifier_root_selections {
        bail!("qualification evidence changed its admitted verifier selections");
    }
    let current = resolve_current_bundle_verifier_identity_against_admitted(
        state,
        authority,
        context,
        verifier_ref,
        verifier_parameters,
        CurrentVerifierContext {
            content: CurrentVerifierContent::Root(retained_selections.as_ref()),
            logical_project_root: evidence.verifier.admitted_project_root.as_deref(),
            binding_subject_authority: Some(sealed.resolution_subject_authority()),
            sealed_request: Some(&sealed),
            verified_thread_id: Some(evidence.verifier.thread_id.as_str()),
            project_context_resolver,
            pinned_admission: None,
        },
        Some(admitted_resolution),
    )?;
    // The verifier that ran is compared with the one re-derived now exactly as
    // qualify-product compares them: a launch's deadline-cut process timeout
    // is not a change of verifier.
    require_current_verifier_artifact(&capsule, &current, &evidence.verifier.thread_id)?;
    Ok(current)
}

fn current_root_selection_inputs(
    selections: Option<&ResolvedExternalProductSelections>,
) -> anyhow::Result<ProductSelectionInputs> {
    let Some(selections) = selections else {
        return Ok(Vec::new());
    };
    let inputs = selections
        .iter()
        .map(|(_, selected)| ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: selected.declaration_id.clone(),
                witness_hash: selected.witness_hash.clone(),
                witness_source: selected.witness_source.clone(),
                qualification_hash: selected
                    .qualification
                    .as_ref()
                    .map(|proof| proof.attestation_hash.clone()),
                remote_testimony: None,
            },
        })
        .collect();
    ryeos_state::external_content::products::composition::canonicalize_product_selection_inputs(
        inputs,
    )
}

fn current_verifier_binding_subject_authority<'a>(
    admitted: Option<&'a SubjectResolutionAuthority>,
    projectless: &'a SubjectResolutionAuthority,
) -> &'a SubjectResolutionAuthority {
    admitted.unwrap_or(projectless)
}

/// Re-resolve the current verifier identity: the unguarded resolution phase.
///
/// Verifier re-resolution is split into two phases so that no CAS mutation
/// guard is ever held while a handler process may start.
///
/// Resolution (this function) runs root preflight, composition, effective
/// program preparation, validation and managed runtime selection with no
/// guard held, because composition always starts a handler process and
/// parsing does so on a cache miss. Its signature accepts no guard and it
/// refuses to start when the calling thread already retains one. The only
/// guarded work inside it is state-only: opening temporary staged CAS roots
/// and reading the exact realization-member manifest for a direct artifact.
/// Each takes its own short guard. The temporary publication keeps its staged
/// roots durable without a held guard, and the ordinary admission helpers it
/// is passed to acquire their own guard only around their CAS writes. The
/// returned identity carries digests, identities and an Engine handle, never
/// a guard.
///
/// Admission is the caller's guarded phase. A caller that needs any state
/// fact to hold under a guard acquires the guard after this function returns
/// and re-reads that fact by exact hash or re-authenticates the current head.
/// That is why the gap between the phases is safe: a shared guard only ever
/// excluded exclusive CAS owners, never ordinary publishers, and anything an
/// exclusive owner removes or changes in the gap is refused by the caller's
/// guarded re-read rather than accepted from this function's earlier view.
pub(in crate::external_content) fn resolve_current_bundle_verifier_identity_against_admitted(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    context: &HandlerContext,
    verifier_ref: &str,
    verifier_parameters: &serde_json::Value,
    verifier_context: CurrentVerifierContext<'_>,
    admitted_resolution: Option<&ResolutionOutput>,
) -> anyhow::Result<CurrentBundleVerifierIdentity> {
    require_unguarded_resolution("current qualification verifier resolution")?;
    crate::owned_operation::owner_authority(
        state,
        &context.fingerprint,
        crate::owned_operation::OwnedOperation::ProductQualification,
    )?;
    state.engine.with_checked_bundle_generation(|_| {
        resolve_current_bundle_verifier_identity_in_generation(
            state,
            authority,
            context,
            verifier_ref,
            verifier_parameters,
            verifier_context,
            admitted_resolution,
        )
    })
}

fn resolve_current_bundle_verifier_identity_in_generation(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    context: &HandlerContext,
    verifier_ref: &str,
    verifier_parameters: &serde_json::Value,
    verifier_context: CurrentVerifierContext<'_>,
    admitted_resolution: Option<&ResolutionOutput>,
) -> anyhow::Result<CurrentBundleVerifierIdentity> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(verifier_ref)?;
    if canonical.to_string() != verifier_ref || canonical.suffix.is_some() {
        bail!("qualification verifier must be an exact canonical Bundle ref");
    }
    let kind = canonical.kind.clone();
    let (verifier_root_selections, inherited) = match verifier_context.content {
        CurrentVerifierContent::Root(selections) => (selections, None),
        CurrentVerifierContent::Inherited(realizations) => (None, Some(realizations)),
    };
    let product_selections = current_root_selection_inputs(verifier_root_selections)?;
    let mut project_context_lease: Option<Box<dyn QualificationProjectContextLease>> = None;
    let (request_engine, plan_context, project_binding, project_root) = if let Some(sealed) =
        verifier_context.sealed_request
    {
        if sealed.item_ref() != verifier_ref {
            bail!("qualification verifier ref differs from its sealed launch request");
        }
        if sealed.admitted_parameters_digest()?
            != ryeos_state::objects::canonical_value_digest(verifier_parameters)?
        {
            bail!("qualification verifier parameters differ from its sealed launch request");
        }
        let exact_authority = sealed.project_authority().clone();
        exact_authority.validate()?;
        match &exact_authority {
            ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => {
                let plan_context = sealed.qualification_plan_context(None)?;
                let EffectivePrincipal::Local(principal) = &plan_context.requested_by else {
                    bail!(
                        "independent product qualification rejects delegated verifier principals"
                    );
                };
                sealed_authority::narrowed_to_sealed_authority(
                    context,
                    principal,
                    &plan_context.current_site_id,
                    &plan_context.origin_site_id,
                )?;
                if plan_context.current_site_id != state.threads.site_id() {
                    bail!("projectless verifier current site differs from the serving node");
                }
                let engine = Arc::clone(&state.engine);
                let binding =
                    crate::thread_lifecycle::AdmittedProjectBinding::explicit_projectless(
                        &engine,
                        &plan_context,
                    )?;
                (engine, plan_context, binding, None)
            }
            ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                display_path: Some(display_path),
                snapshot_hash,
                realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
                ..
            } => {
                let resolver = verifier_context
                    .project_context_resolver
                    .context("pinned qualification verifier has no snapshot resolver")?;
                let verified_thread_id = verifier_context
                    .verified_thread_id
                    .context("pinned qualification verifier names no verified run")?;
                // The verified run's own record must name this exact base
                // generation; a mismatch refuses like any unreachable hash.
                let recorded_base = state
                    .state_store
                    .with_state_db(|db| db.get_thread(verified_thread_id))?
                    .and_then(|row| row.base_project_snapshot_hash);
                if recorded_base.as_deref() != Some(snapshot_hash.as_str()) {
                    bail!("pinned snapshot is not reachable");
                }
                let lease = resolver.resolve_read_only_snapshot(
                    verified_thread_id,
                    snapshot_hash,
                    display_path,
                    &format!("qualification-verifier-{}", uuid::Uuid::new_v4()),
                )?;
                if lease.snapshot_hash() != snapshot_hash
                    || lease.original_path() != display_path
                    || lease.pinned_materialization().snapshot_hash() != snapshot_hash
                    || lease.pinned_materialization().path() != lease.effective_path()
                    || lease.workspace_lifeline().path().is_none()
                    || !lease
                        .workspace_lifeline()
                        .owns_effective_path(lease.effective_path())
                    || !lease
                        .pinned_materialization()
                        .owns_path(lease.effective_path())?
                {
                    bail!("qualification snapshot resolver returned a contradictory lease");
                }
                lease.pinned_materialization().ensure_path_binding()?;
                let engine = Arc::clone(lease.request_engine());
                let plan_context =
                    sealed.qualification_plan_context(Some(lease.effective_path()))?;
                let EffectivePrincipal::Local(principal) = &plan_context.requested_by else {
                    bail!(
                        "independent product qualification rejects delegated verifier principals"
                    );
                };
                sealed_authority::narrowed_to_sealed_authority(
                    context,
                    principal,
                    &plan_context.current_site_id,
                    &plan_context.origin_site_id,
                )?;
                if plan_context.current_site_id != state.threads.site_id() {
                    bail!("pinned verifier current site differs from the serving node");
                }
                let binding =
                    crate::thread_lifecycle::AdmittedProjectBinding::from_qualification_snapshot(
                        &engine,
                        &plan_context,
                        exact_authority.clone(),
                        lease.original_path(),
                        lease.effective_path(),
                        lease.pinned_materialization(),
                        Arc::clone(lease.workspace_lifeline()),
                    )?;
                let project_root = lease.effective_path().to_path_buf();
                project_context_lease = Some(lease);
                (engine, plan_context, binding, Some(project_root))
            }
            _ => bail!(
                "qualification verifier project authority is not projectless or read-only pinned"
            ),
        }
    } else if let Some(pinned) = verifier_context.pinned_admission {
        use ryeos_state::objects::{ExecutionProjectAuthority, PinnedProjectRealization};
        let ExecutionProjectAuthority::PinnedGeneration {
            snapshot_hash,
            realization: PinnedProjectRealization::ReadOnly,
            workspace_outputs: None,
            ..
        } = pinned.project_authority
        else {
            bail!("qualification selected-slot admission is not read-only pinned authority");
        };
        if !matches!(
            &pinned.plan_context.project_context,
            ProjectContext::SnapshotHash { hash } if hash == snapshot_hash
        ) || pinned.plan_context.subject_resolution_authority
            != (SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: snapshot_hash.clone(),
            })
        {
            bail!("qualification selected-slot admission snapshot authority differs");
        }
        if pinned.project_binding.exact_authority() != pinned.project_authority
            || pinned.project_binding.subject_resolution_authority()
                != &pinned.plan_context.subject_resolution_authority
        {
            bail!("qualification pinned project binding differs from its exact plan context");
        }
        let EffectivePrincipal::Local(principal) = &pinned.plan_context.requested_by else {
            bail!("independent product qualification rejects delegated verifier principals");
        };
        sealed_authority::narrowed_to_sealed_authority(
            context,
            principal,
            &pinned.plan_context.current_site_id,
            &pinned.plan_context.origin_site_id,
        )?;
        if pinned.plan_context.current_site_id != state.threads.site_id() {
            bail!("pinned verifier current site differs from the serving node");
        }
        (
            Arc::clone(pinned.request_engine),
            pinned.plan_context.clone(),
            pinned.project_binding.clone(),
            Some(pinned.project_root.to_path_buf()),
        )
    } else {
        // Legacy in-memory callers are retained for projectless unit
        // fixtures only. Production evidence paths always carry a sealed
        // capsule and cannot invent project authority here.
        let plan_context = PlanContext {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: context.fingerprint.clone(),
                scopes: context.scopes.clone(),
            }),
            project_context: ProjectContext::None,
            subject_resolution_authority: SubjectResolutionAuthority::Projectless,
            current_site_id: state.threads.site_id().to_owned(),
            origin_site_id: context.execution_origin(state.threads.site_id()),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let engine = Arc::clone(&state.engine);
        let binding = crate::thread_lifecycle::AdmittedProjectBinding::explicit_projectless(
            &engine,
            &plan_context,
        )?;
        (engine, plan_context, binding, None)
    };
    let projectless_binding_authority = SubjectResolutionAuthority::Projectless;
    let admitted_binding_authority = verifier_context
        .pinned_admission
        .map(|pinned| &pinned.plan_context.subject_resolution_authority)
        .unwrap_or(&projectless_binding_authority);
    let binding_subject_authority = current_verifier_binding_subject_authority(
        verifier_context.binding_subject_authority,
        admitted_binding_authority,
    );
    if let Some(sealed) = verifier_context.sealed_request
        && verifier_context.binding_subject_authority != Some(sealed.resolution_subject_authority())
    {
        bail!("qualification binding subject authority differs from its sealed verifier capsule");
    }
    // The verifier generation states its logical project when the pinned
    // admission carries one. A bundle verifier's own trust does not depend on
    // it, and a pinned verifier may legitimately state none, so there is no
    // refusal here.
    let roots = request_engine
        .resolution_roots(project_root.clone(), plan_context.signer_project().clone());
    // Admit the exact current subject before choosing its execution route.
    // A signed delegated runtime need not declare a root executor chain.
    let preflight = crate::thread_lifecycle::preflight_root_execution(
        crate::thread_lifecycle::ResolveRootExecutionParams {
            engine: &request_engine,
            plan_context,
            project_binding,
            node_history_policy: state.node_history_policy()?,
            item_ref: verifier_ref,
            ref_bindings: std::collections::BTreeMap::new(),
            product_selections,
            launch_mode: "wait",
            parameters: verifier_parameters.clone(),
            usage_subject: None,
            usage_subject_asserted_by: None,
            creates_chain_root: true,
        },
    )
    .context("admit current qualification verifier root")?;
    let admission = &preflight.root_admission;
    let admitted_definition_digest = admission
        .resolution_output()
        .effective_definition_digest()?
        .as_str()
        .to_owned();
    let verified = admission.verified_subject();
    let mut resolution = admission.resolution_output().clone();
    require_reproducible_current_verifier_lane(&resolution.composed.derived, false)?;
    if verified.trust_class != ryeos_engine::contracts::TrustClass::Trusted
        || verified.resolved.canonical_ref.to_string() != resolution.root.resolved_ref
        || verified.resolved.content_hash != resolution.root.source_content_digest
        || verified.resolved.raw_content_digest != resolution.root.raw_content_digest
        || verified.resolved.source_space != resolution.root.source_space
        || verified.resolved.source_root != resolution.root.source_root
        || verified.signer.as_ref().map(|signer| signer.0.as_str())
            != resolution.root.signer_fingerprint.as_deref()
    {
        bail!("current qualification verifier is not an exact trusted Bundle source");
    }

    // Re-run the same source-closure owner against current signed source. Live
    // locators, captured content and prepared content dependencies remain
    // unsupported; root product selections are retained typed recipe facts,
    // not a request to reopen their historical Config sources.
    let contract = request_engine
        .kinds
        .get(&kind)
        .and_then(|schema| schema.external_content_contract());
    if inherited.is_some() {
        let declarer = ryeos_engine::external_content::declaring_authority(&resolution)?;
        if ryeos_engine::external_content::effective_external_content_declarations(
            &resolution,
            contract,
            declarer,
        )?
        .is_some()
        {
            bail!("qualification probe must inherit its inputs without additional declarations");
        }
    } else if verifier_root_selections.is_none() {
        let declarer = ryeos_engine::external_content::declaring_authority(&resolution)?;
        let declarations = ryeos_engine::external_content::effective_external_content_declarations(
            &resolution,
            contract,
            declarer,
        )?
        .context("qualification verifier declares no fixed-pin subject")?;
        if declarations.is_empty()
            || declarations.iter().any(|declaration| {
                declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
                    || declaration.locator.is_some()
                    || declaration.digest.is_none()
            })
        {
            bail!(
                "qualification verifier current-identity checks support only locator-free fixed pins"
            );
        }
    }
    // Opening the staged roots is a state-only guarded segment. The lease is
    // handed to its publication owner in the same expression that opens it,
    // so no later failure point in the segment (including its trailing guard
    // check) can drop a bare lease; the publication's own drop discards the
    // stage. The stage stays durable after the guard drops; source and
    // realization admission below acquire their own guard only around their
    // CAS writes.
    let mut publication = Some(with_state_guard(authority, |guard| {
        let publication_authority = authority.try_clone()?;
        Ok(ryeos_state::PendingCasPublication::new(
            publication_authority,
            authority
                .require_recovery()?
                .begin_staged_cas_roots_admitted(guard, "qualification-verifier-recheck")?,
        ))
    })?);
    let source_contract = request_engine
        .kinds
        .get(&kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.source_closure.as_ref());
    let source_policy = if source_contract.is_some() {
        let executor_id = resolution
            .composed
            .composed
            .get("executor_id")
            .and_then(serde_json::Value::as_str)
            .context("qualification Tool has no executor chain")?;
        ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
            executor_id,
            &resolution.root.source_path,
            &kind,
            &request_engine.kinds,
            &request_engine.parser_dispatcher,
            &roots,
            &request_engine.trust_store,
            &request_engine.node_trust_store,
            None,
        )?
    } else {
        None
    };
    // The Tool kind's item-namespace source contract is a ceiling, not a
    // requirement that every executor chain declare adjacent source. Mirror
    // ordinary direct finalization: a chain with no signed source policy has
    // no source closure, while a declared policy is captured by this owner.
    // The complete D2 comparison below still refuses a current/admitted
    // disagreement in either direction.
    let captured_source = crate::source_closure_admission::admit_source_closure_in_publication(
        state,
        &request_engine,
        &kind,
        &mut resolution,
        &roots,
        None,
        source_policy.as_ref(),
        &mut publication,
        None,
    )?;
    let project_mint = crate::runtime_capability_admission::ProjectMint::for_requesting_key(
        &state.config.app_root,
        &request_engine.trust_store,
        &context.fingerprint,
    );
    let preselection_snapshots =
        crate::effective_program_preparation::prepare_preselection_effective_program(
            &request_engine,
            &verified.resolved,
            &mut resolution,
            &roots,
            &request_engine.trust_store,
            None,
            project_mint,
        )
        .map_err(crate::effective_program_preparation::code_config_roots_refusal)?;
    if let Some(admitted) = admitted_resolution
        && resolution
            .composed
            .derived
            .get(ryeos_engine::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY)
            != admitted
                .composed
                .derived
                .get(ryeos_engine::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY)
    {
        bail!("qualification verifier current hook plan differs from its admitted capsule");
    }
    let admitted = match verifier_root_selections {
        Some(selections) => {
            let contract = contract
                .context("selected qualification verifier has no external-content contract")?;
            insert_resolved_product_selections(&mut resolution, selections.clone(), contract)?;
            let preview_policy = selected_verifier_preview_policy(contract)?;
            let preview = crate::external_content_admission::preview_portable_content_dependency_with_realizations(
                state,
                &resolution,
                &preview_policy,
                binding_subject_authority,
                roots.signer_project(),
            )?;
            if !preview.validation.ready_for_admission {
                let consumer = crate::external_content_admission::consumer_authority(
                    &resolution,
                    binding_subject_authority,
                    roots.signer_project(),
                )?;
                return Err(
                    crate::external_content_admission::ContentBindingMissing::from_preview(
                        &consumer,
                        &preview.validation,
                    )
                    .into(),
                );
            }
            let realized = preview
                .realizations
                .context("selected qualification verifier produced no current realization")?;
            resolution.composed.derived.insert(
                EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
                realized.to_value()?,
            );
            crate::external_content_admission::recover_external_realizations(state, &resolution)?
                .context("selected qualification verifier realization is not retained")?
        }
        None => crate::external_content_admission::admit_external_realizations_in_publication(
            state,
            &request_engine,
            &kind,
            &mut resolution,
            &roots,
            binding_subject_authority,
            inherited,
            &mut publication,
        )?
        .context("qualification verifier produced no current external realization")?,
    };
    let semantic_projection =
        ryeos_engine::effective_program::take_recovered_effective_program_derived(&mut resolution);
    let validation = request_engine
        .effective_validators
        .validate(&kind, &resolution)?;
    let candidate = ryeos_engine::effective_program::relock_recovered_effective_program(
        resolution,
        validation,
        semantic_projection,
    )?;
    let config_roots = request_engine.launch_config_roots(&roots)?;
    let config_proofs = preselection_snapshots
        .as_ref()
        .map(|snapshots| std::slice::from_ref(&snapshots.dependency_proof))
        .unwrap_or_default();
    let finalization = ryeos_engine::effective_program::prove_finalization_authority(
        &candidate,
        contract,
        config_proofs,
        &config_roots,
        None,
        Some(admitted.finalization_evidence()),
        captured_source
            .as_ref()
            .map(|captured| captured.finalization_evidence()),
    )?;
    let finalized =
        ryeos_engine::effective_program::finalize_effective_program(candidate, finalization)?;
    let execution = request_engine
        .kinds
        .get(&kind)
        .and_then(|schema| schema.execution())
        .context("qualification verifier has no signed execution contract")?;
    let artifact_identity = match (&execution.terminator, &execution.delegate) {
        (Some(ryeos_engine::kind_registry::TerminatorDecl::Subprocess { .. }), None) => {
            let resolved_request = admission.execution_request(
                crate::thread_lifecycle::RootExecutionRoute::RootExecutorChain,
                "wait".to_owned(),
                verifier_parameters.clone(),
            )?;
            let (identity, comparable_plan) =
                runtime_identity::reconstruct_current_direct_artifact_identity(
                    state,
                    authority,
                    context,
                    &request_engine,
                    &resolved_request,
                    &finalized,
                    verifier_context.logical_project_root,
                )?;
            (identity, Some(comparable_plan))
        }
        (None, Some(delegation)) => {
            use crate::thread_lifecycle::managed_runtime_identity as managed;
            if verifier_context.logical_project_root.is_some() {
                bail!("managed verifier cannot assert a direct-plan logical root");
            }
            let ryeos_engine::kind_registry::DelegationVia::RuntimeRegistry { serves_kind } =
                &delegation.via;
            // Current managed launch binds the selected runtime to the actual
            // admitted root kind. Do not certify a delegation override that
            // that launch owner would reject.
            if serves_kind.as_deref().is_some_and(|served| served != kind) {
                bail!(
                    "qualification delegation override is not supported by the managed launch owner"
                );
            }
            let selection =
                managed::resolve_current_managed_runtime_selection(&request_engine, None, &kind)?;
            let executor =
                managed::resolve_current_managed_executor_identity(&request_engine, &selection)?;
            (
                managed::managed_runtime_artifact_identity(&selection, &executor)?,
                None,
            )
        }
        _ => bail!("qualification verifier execution route has no reproducible launch artifact"),
    };
    let (artifact_identity, comparable_plan) = artifact_identity;
    let realizations = ExternalContentRealizationSet::from_value(
        finalized
            .resolution()
            .composed
            .derived
            .get(EXTERNAL_REALIZATIONS_DERIVED_KEY)
            .context("current verifier lost its admitted inputs")?,
    )?;
    let effective_definition_digest = finalized.effective_definition_digest().as_str().to_owned();
    // Keep the temporary publication and proofs live through finalization and
    // direct artifact reconstruction. Its
    // staged roots are never promoted; the durable binding/product owners
    // remain the authority for the retained bytes.
    drop(admitted);
    drop(captured_source);
    drop(preselection_snapshots);
    drop(publication);
    Ok(CurrentBundleVerifierIdentity {
        admitted_definition_digest,
        effective_definition_digest,
        artifact_identity,
        comparable_plan,
        request_engine,
        _project_context_lease: project_context_lease,
        resolution: finalized.resolution().clone(),
        realizations,
    })
}

fn require_reproducible_current_verifier_lane(
    derived: &std::collections::HashMap<String, serde_json::Value>,
    allow_product_selections: bool,
) -> anyhow::Result<()> {
    if let Some(value) = derived.get(ryeos_engine::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY) {
        let hooks = ryeos_engine::hooks::EffectiveHookPlan::from_value(value)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        if hooks
            .sources
            .iter()
            .any(|source| source.source_space == ItemSpace::Project)
        {
            bail!(
                "qualification verifier uses Project hook authority, whose retained current context is unsupported"
            );
        }
    }
    if derived.contains_key(
        ryeos_engine::content_dependencies::EFFECTIVE_CONTENT_DEPENDENCIES_DERIVED_KEY,
    ) {
        bail!(
            "qualification verifier uses prepared content dependencies, whose current authority is unsupported"
        );
    }
    if !allow_product_selections
        && derived
            .contains_key(ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY)
    {
        bail!(
            "qualification verifier uses prepared product selections, whose current authority is unsupported"
        );
    }
    Ok(())
}

fn selected_verifier_preview_policy(
    contract: &ryeos_engine::kind_registry::KindExternalContentDecl,
) -> anyhow::Result<ryeos_engine::runtime_registry::LaunchContentExternalPolicy> {
    let max_declarations = u16::try_from(contract.max_declarations)
        .context("qualification verifier declaration ceiling exceeds the launch wire")?;
    Ok(
        ryeos_engine::runtime_registry::LaunchContentExternalPolicy {
            allowed_mount_roots: contract.allowed_mount_roots.clone(),
            max_declarations,
            large_content_max_total_bytes: contract.large_content.as_ref().map(|grant| {
                grant
                    .max_total_bytes
                    .unwrap_or(ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES)
            }),
        },
    )
}

/// Fresh consumption requires the exact current published qualification and
/// applies expiry. Current-policy eligibility remains a separate caller check.
pub(super) fn load_current_qualification(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    owner_principal: &str,
    qualification_hash: &str,
) -> anyhow::Result<VerifiedQualificationWitness> {
    load_current_qualification_with_key(
        authority,
        guard,
        limits,
        owner_principal,
        qualification_hash,
        state.identity.verifying_key(),
    )
}

pub(crate) fn load_current_qualification_with_key(
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    owner_principal: &str,
    qualification_hash: &str,
    node_key: &lillux::crypto::PublicKey,
) -> anyhow::Result<VerifiedQualificationWitness> {
    require_canonical_hash("qualification witness", qualification_hash)?;
    let value = load_product_attestation_value(authority, qualification_hash, limits, guard)?
        .context("qualification witness is absent")?;
    let attestation = Attestation::from_value(&value)?;
    let evidence = ProductQualificationEvidence::verify_attestation_for_owner(
        &attestation,
        node_key,
        owner_principal,
    )?;
    let coordinate = QualificationCoordinate::from_evidence(&evidence)?;
    let QualificationWitnessLookup::Found(witness) = lookup_qualification_witness_hash_guarded(
        authority,
        &coordinate,
        qualification_hash,
        node_key,
        limits,
        guard,
    )?
    else {
        bail!("qualification witness is not currently published");
    };
    if witness
        .attestation
        .is_expired_at(&lillux::time::iso8601_now())?
    {
        bail!("qualification witness is expired");
    }
    Ok(witness)
}

/// Every check a published local qualification must pass against today's
/// signed relationship before a product selection may rely on it: the proof
/// names the exact selected product and manifest, the current signed policy
/// still accepts it, a policy with a consumer context still matches the
/// current consumer content, the current verifier identity is the proof's,
/// the verifier's recorded execution still verifies, and the proof is still
/// the published, unexpired qualification at the end.
///
/// Callers must not hold a CAS guard: this re-resolves signed definitions and
/// the verifier, and confines its own state reads to short guarded segments.
/// `recheck_product` additionally re-reads the product fresh in the final
/// segment, for callers that load it fresh themselves.
pub(in crate::external_content) fn verify_loaded_qualification_against_relationship(
    state: &AppState,
    context: &HandlerContext,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    policy_ref: &str,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
    proof: &VerifiedQualificationWitness,
    product: &ryeos_state::external_content::products::publication::VerifiedProductWitness,
    recheck_product: bool,
    project_context_resolver: Option<&dyn QualificationProjectContextResolver>,
) -> anyhow::Result<()> {
    if proof.evidence.product_witness_hash != product.attestation_hash
        || proof.evidence.product_coordinate
            != ProductCaptureCoordinate::from_evidence(&product.evidence)?
        || proof.evidence.result.subject_manifest_hash != product.evidence.manifest_hash
    {
        bail!("qualification does not prove the exact selected product witness and manifest");
    }
    let current_policy = resolve_current_bundle_qualification_policy(state, policy_ref)?;
    if let Some(consumer_context) = &current_policy.policy.consumer_execution_context {
        consumer_context.validate_relationship_consumer(&relationship.consumer)?;
        require_current_consumer_content_for_selection(
            state,
            authority,
            limits,
            &current_policy,
            relationship,
            &proof.evidence,
            &product.evidence.manifest_hash,
            QualificationOrigin::Local,
        )?;
        // The shared evidence and execution_evidence::verify_current below
        // must also rejoin the exact settled Q transcript and enclosing root.
    }
    let current_verifier = resolve_current_bundle_verifier_identity_for_evidence(
        state,
        authority,
        limits,
        context,
        &current_policy.policy.verifier_ref,
        &current_policy.policy.verifier_parameters,
        &proof.evidence,
        project_context_resolver,
    )?;
    proof.evidence.validate_current_policy(
        &current_policy,
        &current_verifier.effective_definition_digest,
        &relationship.qualification.required_claims,
    )?;
    execution_evidence::verify_current(
        state,
        authority,
        context,
        &proof.evidence,
        &current_verifier,
        project_context_resolver,
    )?;
    // Verifier re-resolution ran unguarded; the accepted proof must still be
    // the published, unexpired qualification at the end of this admission.
    require_qualification_still_current(
        state,
        authority,
        limits,
        &product.evidence.owner_principal,
        proof,
        recheck_product.then_some(product),
    )
}

/// Origin-side export check for a qualification whose policy carries a
/// consumer execution context. The runtime-snapshot check refuses such a
/// policy by design, so the proof is instead re-verified exactly as product
/// selection admits it: the product is loaded fresh, the signed relationship
/// the evidence was captured under is resolved today and must still name the
/// policy's consumer and this policy, and the full admission checks run
/// against it. Export therefore signs only what the origin would itself
/// select on now.
///
/// Callers must not hold a CAS guard.
pub(crate) fn verify_current_product_qualification_for_export(
    state: &AppState,
    context: &HandlerContext,
    witness: &VerifiedQualificationWitness,
    project_context_resolver: &dyn QualificationProjectContextResolver,
) -> anyhow::Result<VerifiedQualificationWitness> {
    let evidence = &witness.evidence;
    let consumer_context = evidence
        .policy_source
        .policy
        .consumer_execution_context
        .as_ref()
        .context("product qualification export check requires a consumer execution context")?;
    let retained = evidence
        .consumer_content
        .as_ref()
        .context("consumer qualification evidence has no retained content")?;
    let relationship_ref = retained
        .declaration_authority
        .captured_relationship()?
        .canonical_ref
        .clone();
    let policy_ref = evidence.policy_source.canonical_ref.clone();
    let owner_principal = &context.fingerprint;
    crate::owned_operation::owner_authority(
        state,
        &context.fingerprint,
        crate::owned_operation::OwnedOperation::ProductQualification,
    )?;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    require_unguarded_resolution("product qualification export check")?;
    let authority = state.state_store.pinned_state_authority()?;
    let (proof, product) = with_state_guard(&authority, |guard| {
        let proof = load_current_qualification(
            state,
            &authority,
            guard,
            limits,
            owner_principal,
            &witness.attestation_hash,
        )?;
        let product = super::product_receipt::load_product_source(
            state,
            &authority,
            guard,
            limits,
            owner_principal,
            &proof.evidence.product_witness_hash,
            &proof.evidence.witness_source,
            super::product_receipt::ProductSourceVerification::Fresh,
        )?;
        Ok((proof, product))
    })?;
    if proof.attestation_hash != witness.attestation_hash || proof.evidence != witness.evidence {
        bail!("qualification changed while the origin re-verified it");
    }
    let relationship = resolve_current_consumer_relationship(
        state,
        &relationship_ref,
        consumer_context,
        &policy_ref,
    )?;
    // Selection also requires the product to fit today's relationship and
    // bounds; export refuses what the origin would no longer select.
    relationship.validate_compatible_product_evidence(&product.evidence)?;
    with_state_guard(&authority, |guard| {
        ryeos_state::external_content::products::publication::verify_product_manifest_against_bounds(
            &authority,
            &product.evidence,
            &relationship.required_product.bounds,
            limits,
            guard,
        )
    })?;
    verify_loaded_qualification_against_relationship(
        state,
        context,
        &authority,
        limits,
        &policy_ref,
        &relationship,
        &proof,
        &product,
        true,
        Some(project_context_resolver),
    )?;
    Ok(proof)
}

/// The one signed relationship entry in the named Config that selects the
/// policy's consumer under exactly this qualification policy. Absence or
/// ambiguity refuses: a relationship is never chosen by position or by name
/// alone.
fn resolve_current_consumer_relationship(
    state: &AppState,
    relationship_ref: &str,
    consumer_context: &ryeos_state::external_content::products::qualification::ProductQualificationConsumerExecutionContext,
    policy_ref: &str,
) -> anyhow::Result<ryeos_state::external_content::products::composition::ProductRelationship> {
    let relationships = state.engine.with_checked_bundle_generation(|generation| {
        let authored =
            resolve_consumer_definition_in_generation(generation, relationship_ref, "config")?;
        ryeos_state::external_content::products::composition::ProductRelationships::from_value(
            authored
                .composed
                .composed
                .get("product_relationships")
                .context("product relationship Config has no relationships")?
                .clone(),
        )
    })?;
    let mut matching = relationships.relationships.into_iter().filter(|candidate| {
        candidate.qualification.policy_ref.as_deref() == Some(policy_ref)
            && consumer_context
                .validate_relationship_consumer(&candidate.consumer)
                .is_ok()
    });
    let selected = matching
        .next()
        .context("no signed product relationship selects this consumer under this policy")?;
    if matching.next().is_some() {
        bail!("more than one signed product relationship selects this consumer under this policy");
    }
    Ok(selected)
}

/// Reuse ordinary product-selection admission for a node-signed external
/// runtime binding. The binding names an owner and policy, but neither may
/// manufacture a verified request context: the current node-signed operator
/// grant supplies that authority. This is a fresh read-only check, not a
/// contact permit or retained recovery proof.
/// `project_context_resolver` is required when the qualification's verifier
/// ran on the pinned project lane: re-verifying it resolves its retained
/// snapshot, exactly as qualify did.
pub(crate) fn verify_current_external_runtime_qualification(
    state: &AppState,
    binding: &crate::node_config::sections::external_execution::ExternalRuntimeQualificationBinding,
    expected_manifest_hash: &str,
    project_context_resolver: Option<&dyn QualificationProjectContextResolver>,
) -> anyhow::Result<VerifiedQualificationWitness> {
    binding.validate()?;
    require_canonical_hash("external runtime manifest", expected_manifest_hash)?;
    let operator = crate::owned_operation::owner_authority(
        state,
        &binding.owner_principal,
        crate::owned_operation::OwnedOperation::ProductQualification,
    )?;
    let context = operator.handler_context();
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    require_unguarded_resolution("external runtime qualification check")?;
    let authority = state.state_store.pinned_state_authority()?;
    // State-only segment: the published qualification and its fresh product.
    // Policy and verifier resolution below run unguarded; the final segment
    // re-authenticates both heads so the result is current at its end.
    let (proof, product) = with_state_guard(&authority, |guard| {
        let proof = load_current_qualification(
            state,
            &authority,
            guard,
            limits,
            &binding.owner_principal,
            &binding.attestation_hash,
        )?;
        let product = super::product_receipt::load_product_source(
            state,
            &authority,
            guard,
            limits,
            &binding.owner_principal,
            &proof.evidence.product_witness_hash,
            &proof.evidence.witness_source,
            super::product_receipt::ProductSourceVerification::Fresh,
        )?;
        Ok((proof, product))
    })?;
    if proof.evidence.product_witness_hash != product.attestation_hash
        || proof.evidence.product_coordinate
            != ProductCaptureCoordinate::from_evidence(&product.evidence)?
        || proof.evidence.result.subject_manifest_hash != product.evidence.manifest_hash
        || proof.evidence.result.subject_manifest_hash != expected_manifest_hash
    {
        bail!("external runtime qualification differs from its exact current product");
    }
    let policy_ref = binding
        .qualification
        .policy_ref
        .as_deref()
        .context("external runtime qualification has no signed policy")?;
    let current_policy = resolve_current_bundle_qualification_policy(state, policy_ref)?;
    if current_policy.policy.consumer_execution_context.is_some() {
        bail!("external runtime snapshot qualification cannot borrow a Worker consumer context");
    }
    let current_verifier = resolve_current_bundle_verifier_identity_for_evidence(
        state,
        &authority,
        limits,
        &context,
        &current_policy.policy.verifier_ref,
        &current_policy.policy.verifier_parameters,
        &proof.evidence,
        project_context_resolver,
    )?;
    proof.evidence.validate_current_policy(
        &current_policy,
        &current_verifier.effective_definition_digest,
        &binding.qualification.required_claims,
    )?;
    execution_evidence::verify_current(
        state,
        &authority,
        &context,
        &proof.evidence,
        &current_verifier,
        project_context_resolver,
    )?;
    require_qualification_still_current(
        state,
        &authority,
        limits,
        &binding.owner_principal,
        &proof,
        Some(&product),
    )?;
    Ok(proof)
}

/// Final guarded segment for read-only freshness checks whose resolution ran
/// unguarded: the same qualification must still be the published, unexpired
/// witness, and, when the caller relied on one, the same fresh product.
pub(in crate::external_content) fn require_qualification_still_current(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    owner_principal: &str,
    proof: &VerifiedQualificationWitness,
    product: Option<&ryeos_state::external_content::products::publication::VerifiedProductWitness>,
) -> anyhow::Result<()> {
    with_state_guard(authority, |guard| {
        let current = load_current_qualification(
            state,
            authority,
            guard,
            limits,
            owner_principal,
            &proof.attestation_hash,
        )?;
        if current.attestation_hash != proof.attestation_hash || current.evidence != proof.evidence
        {
            bail!("qualification witness changed while its current verifier was re-resolved");
        }
        if let Some(product) = product {
            let fresh = super::product_receipt::load_product_source(
                state,
                authority,
                guard,
                limits,
                owner_principal,
                &proof.evidence.product_witness_hash,
                &proof.evidence.witness_source,
                super::product_receipt::ProductSourceVerification::Fresh,
            )?;
            if fresh.attestation_hash != product.attestation_hash
                || fresh.evidence.manifest_hash != product.evidence.manifest_hash
            {
                bail!("qualified product witness changed while its verifier was re-resolved");
            }
        }
        Ok(())
    })
}

/// Re-admit one retained qualification and return the exact current authority
/// pins an operator must review before enabling bundle publication. This is a
/// read-only measurement: it neither authors policy nor publishes CAS state.
///
/// Callers must not hold a CAS guard: this re-resolves the current verifier,
/// which starts handler processes, and confines its own state reads to short
/// guarded segments.
pub fn measure_current_qualification_authority(
    state: &AppState,
    context: &HandlerContext,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    owner_principal: &str,
    qualification_hash: &str,
) -> anyhow::Result<MeasuredQualificationAuthority> {
    measure_current_qualification_authority_with_project_context_resolver(
        state,
        context,
        authority,
        limits,
        owner_principal,
        qualification_hash,
        None,
    )
}

pub fn measure_current_qualification_authority_with_project_context_resolver(
    state: &AppState,
    context: &HandlerContext,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    owner_principal: &str,
    qualification_hash: &str,
    project_context_resolver: Option<&dyn QualificationProjectContextResolver>,
) -> anyhow::Result<MeasuredQualificationAuthority> {
    require_unguarded_resolution("qualification authority measurement")?;
    let proof = with_state_guard(authority, |guard| {
        load_current_qualification(
            state,
            authority,
            guard,
            limits,
            owner_principal,
            qualification_hash,
        )
    })?;
    let current_policy = resolve_current_bundle_qualification_policy(
        state,
        &proof.evidence.policy_source.canonical_ref,
    )?;
    let current_verifier = resolve_current_bundle_verifier_identity_for_evidence(
        state,
        authority,
        limits,
        context,
        &current_policy.policy.verifier_ref,
        &current_policy.policy.verifier_parameters,
        &proof.evidence,
        project_context_resolver,
    )?;
    proof.evidence.validate_current_policy(
        &current_policy,
        &current_verifier.effective_definition_digest,
        &proof.evidence.result.claims,
    )?;
    require_qualification_still_current(state, authority, limits, owner_principal, &proof, None)?;
    Ok(MeasuredQualificationAuthority {
        qualified_product_witness_hash: proof.evidence.product_witness_hash.clone(),
        qualified_product_owner_principal: proof
            .evidence
            .product_coordinate
            .owner_principal
            .clone(),
        qualification_signer_public_key: state
            .identity
            .verifying_key()
            .raw_bytes()
            .try_into()
            .unwrap(),
        qualification_signer_fingerprint: state.identity.fingerprint().to_owned(),
        qualification_policy: current_policy,
        qualification_verifier_effective_definition_digest: current_verifier
            .effective_definition_digest,
        // The identity the qualification attests, now proven current. It is
        // what a publication policy records and what every later reader of
        // this qualification compares exactly; the re-derivation differs from
        // it by the launch's deadline-cut process timeout.
        qualification_verifier_artifact_identity: proof.evidence.verifier.artifact_identity.clone(),
        required_qualification_claims: proof.evidence.result.claims.clone(),
    })
}

/// Recovery authenticates the exact retained proof under its caller's CAS
/// guard. It deliberately does not reapply current-head, current-policy, or
/// wall-clock eligibility.
pub(crate) fn verify_retained_qualification_guarded(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    proof: &AdmittedProductQualification,
    owner_principal: &str,
) -> anyhow::Result<()> {
    require_canonical_hash(
        "retained qualification attestation",
        &proof.attestation_hash,
    )?;
    proof.evidence.validate()?;
    authority.ensure_guard(guard)?;
    let value = load_product_attestation_value(authority, &proof.attestation_hash, limits, guard)?
        .context("retained qualification attestation is absent")?;
    let attestation = Attestation::from_value(&value)?;
    let evidence = ProductQualificationEvidence::verify_attestation_for_owner(
        &attestation,
        state.identity.verifying_key(),
        owner_principal,
    )?;
    if evidence != proof.evidence {
        bail!("retained qualification attestation contradicts its sealed evidence");
    }
    if let Some(content) = &evidence.consumer_content {
        require_retained_consumer_content_closure(authority, guard, limits, content)?;
    }
    ryeos_state::external_content::products::qualification_publication::verify_retained_verifier_realization(
        authority,
        &evidence,
        limits,
        guard,
    )?;
    Ok(())
}

fn require_verifier_consistency(field: &'static str, matches: bool) -> anyhow::Result<()> {
    if !matches {
        return Err(QualificationRefused::stale(format!(
            "qualification verifier consistency failed: {field}"
        )));
    }
    Ok(())
}

/// The one comparison of a launched verifier's capsule with the verifier as it
/// is re-derived now, shared by qualify-product and every later re-measure of a
/// qualification (calibration included). The two identities are the same when
/// they are equal, or equal apart from the plan hash while the plans are equal
/// apart from every process timeout: a launch clamps that timeout to its
/// caller's deadline and a re-derivation has no deadline. Any other difference
/// is a typed `qualification_stale` refusal naming the differing fields and
/// plan paths, never values.
pub(super) fn require_current_verifier_artifact(
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    current_verifier: &CurrentBundleVerifierIdentity,
    launch_thread_id: &str,
) -> anyhow::Result<()> {
    // The two identities are the same when they are equal, or equal apart from
    // the plan hash while the plans are equal apart from every process timeout:
    // a launch clamps that timeout to its caller's deadline and the
    // re-derivation has no deadline. The retained plan, timeout included, is
    // still the one that was admitted and hashed; this only compares.
    let artifact_matches = current_verifier.artifact_identity == capsule.artifact_identity
        || match (
            current_verifier
                .comparable_plan
                .as_ref()
                .map(|plan| &plan.hash),
            &capsule.execution_closure,
        ) {
            (
                Some(current_plan),
                ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
                    execution_plan,
                    ..
                },
            ) => {
                // The relaxed comparison trusts the retained plan, so it must
                // first be the plan the capsule's own hash recorded.
                let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                    execution_plan_hash: recorded_plan_hash,
                    ..
                } = &capsule.artifact_identity
                else {
                    bail!(
                        "qualification verifier retained a direct plan with a non-direct identity"
                    );
                };
                let without_plan_hash =
                    |identity: &ryeos_state::objects::AdmittedLaunchArtifactIdentity| {
                        let mut value = serde_json::to_value(identity)?;
                        if let Some(fields) = value.as_object_mut() {
                            fields.remove("execution_plan_hash");
                        }
                        anyhow::Ok(value)
                    };
                without_plan_hash(&current_verifier.artifact_identity)?
                    == without_plan_hash(&capsule.artifact_identity)?
                    && crate::thread_lifecycle::retained_plan_matches_rederivation(
                        execution_plan,
                        recorded_plan_hash,
                        current_plan,
                    )?
            }
            _ => false,
        };
    if !artifact_matches {
        // Labels identify the failed authority without exposing parameters,
        // source text, plan environment, or an entire artifact document.
        let fields = differing_artifact_fields(
            &serde_json::to_value(&capsule.artifact_identity)?,
            &serde_json::to_value(&current_verifier.artifact_identity)?,
        );
        let plan_hash = |identity: &serde_json::Value| {
            identity
                .get("execution_plan_hash")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("absent")
                .to_owned()
        };
        let launch_plan_hash = plan_hash(&serde_json::to_value(&capsule.artifact_identity)?);
        let current_plan_hash =
            plan_hash(&serde_json::to_value(&current_verifier.artifact_identity)?);
        // The plan the capsule retained at launch against the one re-derived
        // now, both with process timeouts left out: field paths only, never
        // a value. A managed verifier, or a capsule that retained no direct
        // plan, has none to compare.
        let retained_plan = match &capsule.execution_closure {
            ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
                execution_plan,
                ..
            } => Some(execution_plan),
            _ => None,
        };
        let differing_plan_paths =
            launch_plan_differences(retained_plan, current_verifier.comparable_plan.as_ref());
        // The verifier that ran no longer matches what is re-derived now: a
        // typed, caller-visible refusal (409), never a server fault, whose
        // details list the plan paths that differ.
        return Err(QualificationRefused::stale_with_plan_paths(
            format!(
                "qualification verifier consistency failed: current.artifact_identity \
                 ({fields}); execution_plan_hash {launch_plan_hash} (launch, thread {thread}) \
                 against {current_plan_hash} (now); details.differing_plan_paths names each \
                 plan field that differs, without its value",
                thread = launch_thread_id
            ),
            differing_plan_paths,
        ));
    }
    Ok(())
}

fn differing_artifact_fields(admitted: &serde_json::Value, current: &serde_json::Value) -> String {
    let (Some(admitted), Some(current)) = (admitted.as_object(), current.as_object()) else {
        return "shape".to_owned();
    };
    admitted
        .keys()
        .chain(current.keys())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|field| admitted.get(*field) != current.get(*field))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn require_canonical_hash(label: &str, value: &str) -> anyhow::Result<()> {
    if !lillux::valid_hash(value) || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        bail!("{label} is not a canonical digest");
    }
    Ok(())
}

/// The plan fields at which a verifier's retained launch plan and its current
/// re-derivation differ, both with process timeouts left out: JSON pointers,
/// never values. Empty for a managed verifier or a capsule that retained no
/// direct plan.
fn launch_plan_differences(
    retained_plan: Option<&serde_json::Value>,
    current_plan: Option<&crate::thread_lifecycle::ComparablePlan>,
) -> Vec<String> {
    match (retained_plan, current_plan) {
        (Some(retained), Some(current)) => crate::thread_lifecycle::differing_plan_paths(
            &crate::thread_lifecycle::plan_ignoring_run_bound(retained),
            &current.value,
        ),
        _ => Vec::new(),
    }
}

fn require_bounded_name(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 128
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        bail!("{label} is not an exact bounded name");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn direct_runtime_member_requires_exact_executable_file_in_both_manifest_tiers() {
        let executable = "a".repeat(64);
        for (kind, schema) in [
            (
                ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
                ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
            ),
            (
                ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
                ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA,
            ),
        ] {
            let mut manifest = serde_json::json!({
                "kind":kind,
                "schema":schema,
                "entry_count":2,
                "total_bytes":4,
                "entries":[
                    {"path":"bin","kind":"dir"},
                    {"path":"bin/codex","kind":"file","mode":493,
                     "blob_hash":executable,"size":4}
                ],
            });
            assert_eq!(
                super::exact_runtime_member_hash(&manifest, "bin/codex").unwrap(),
                executable
            );
            assert!(super::exact_runtime_member_hash(&manifest, "bin/other").is_err());
            manifest["entries"][1]["mode"] = serde_json::json!(420);
            assert!(super::exact_runtime_member_hash(&manifest, "bin/codex").is_err());
        }
    }

    #[test]
    fn verifier_consistency_diagnostics_refuse_without_disclosing_values() {
        super::require_verifier_consistency("policy.admitted_parameters_digest", true).unwrap();
        let refusal =
            super::require_verifier_consistency("policy.admitted_parameters_digest", false)
                .unwrap_err();
        // A consistency refusal is typed (a 409 conflict), never a server fault.
        let typed = super::QualificationRefused::find(&refusal).expect("typed refusal");
        assert_eq!(typed.code(), super::QualificationRefused::STALE_CODE);
        let error = refusal.to_string();
        assert_eq!(
            error,
            "qualification verifier consistency failed: policy.admitted_parameters_digest"
        );
        let first = serde_json::json!({"execution_plan_hash":"old", "runtime_identity":{"private":"first"}});
        let second = serde_json::json!({"execution_plan_hash":"new", "runtime_identity":{"private":"second"}});
        assert_eq!(
            super::differing_artifact_fields(&first, &second),
            "execution_plan_hash, runtime_identity"
        );
        assert!(super::differing_artifact_fields(&first, &first).is_empty());
    }

    #[test]
    fn a_stale_plan_lists_the_differing_paths_ignoring_the_launch_timeout_and_no_value() {
        let retained = serde_json::json!({"nodes":[{"spec":{
            "timeout_secs":30,"cwd":"/work","env":{"API_TOKEN":"hunter2"}}}]});
        let rederived = serde_json::json!({"nodes":[{"spec":{
            "timeout_secs":900,"cwd":"/work","env":{"API_TOKEN":"correct-horse"}}}]});
        let current = crate::thread_lifecycle::ComparablePlan::of(&rederived).unwrap();
        let paths = super::launch_plan_differences(Some(&retained), Some(&current));
        assert_eq!(paths, vec!["/nodes/0/spec/env/API_TOKEN"]);
        let refusal = super::QualificationRefused::stale_with_plan_paths("stale", paths.clone());
        let typed = super::QualificationRefused::find(&refusal).expect("typed refusal");
        assert_eq!(typed.code(), super::QualificationRefused::STALE_CODE);
        let details = typed.details().expect("details").to_string();
        assert!(details.contains("/nodes/0/spec/env/API_TOKEN"));
        assert!(!details.contains("hunter2") && !details.contains("correct-horse"));

        assert!(super::launch_plan_differences(None, Some(&current)).is_empty());
        assert!(super::launch_plan_differences(Some(&retained), None).is_empty());
    }
    use super::*;
    use std::collections::BTreeMap;

    use ryeos_state::external_content::products::composition::{
        ProductRelationship, ProductRelationshipConsumer, ProductRelationshipProducer,
        ProductRelationshipQualification, ProductRelationshipRequiredProduct,
        RESOLVED_EXTERNAL_PRODUCT_SELECTION_SCHEMA, ResolvedExternalProductSelection,
        ResolvedProductConsumerSource, ResolvedProductDeclaration,
    };
    use ryeos_state::external_content::products::{
        ProductBounds, ProductProducerAdmission, ProductStorage,
    };
    use ryeos_state::objects::canonical_value_digest;
    use ryeos_state::objects::thread_snapshot::ThreadSnapshotBuilder;
    use ryeos_state::objects::{ExternalContentMountRoot, ExternalContentRealization};

    fn request() -> ProductQualificationRequest {
        ProductQualificationRequest {
            witness_hash: "a".repeat(64),
            witness_source: ProductWitnessSource::LocalCapture {},
            relationship_name: "linux_runtime".to_owned(),
            verifier_chain_root_id: "T-verifier".to_owned(),
            verifier_thread_id: "T-verifier".to_owned(),
        }
    }

    fn realizations(
        mode: ExternalContentMode,
        manifest_hash: String,
    ) -> ExternalContentRealizationSet {
        ExternalContentRealizationSet::new(vec![ExternalContentRealization {
            id: "subject".to_owned(),
            kind: ExternalContentKind::Tree,
            mode,
            manifest_hash,
            entry_count: 3,
            total_bytes: 7,
            mount_root: ExternalContentMountRoot::ExecutionRuntime,
            mount: "qualification/subject".to_owned(),
        }])
        .unwrap()
    }

    fn verifier_terminal_fixture() -> (
        ProductQualificationRequest,
        ThreadSnapshot,
        ThreadSnapshot,
        String,
    ) {
        let operator = format!("fp:{}", "9".repeat(64));
        let request = ProductQualificationRequest {
            verifier_chain_root_id: "T-verifier-root".to_owned(),
            verifier_thread_id: "T-verifier-terminal".to_owned(),
            ..request()
        };
        let root = ThreadSnapshotBuilder::new(
            request.verifier_chain_root_id.clone(),
            request.verifier_chain_root_id.clone(),
            "tool",
            "tool:test/verifier",
            "native:test-runtime",
        )
        .requested_by(Some(operator.clone()))
        .build();
        let terminal = ThreadSnapshotBuilder::new(
            request.verifier_thread_id.clone(),
            request.verifier_chain_root_id.clone(),
            "tool",
            "tool:test/verifier",
            "native:test-runtime",
        )
        .status(ThreadStatus::Completed)
        .requested_by(Some(operator.clone()))
        .admitted_launch_capsule_hash("a".repeat(64))
        .started_at(Some("2026-09-08T00:00:00Z".to_owned()))
        .finished_at(Some("2026-09-08T00:00:01Z".to_owned()))
        .result(Some(serde_json::json!({"qualified": true})))
        .build();
        (request, root, terminal, operator)
    }

    fn root_selection() -> ResolvedExternalProductSelection {
        let parameters = serde_json::json!({});
        let producer = ProductRelationshipProducer {
            canonical_ref: "graph:test/build".to_owned(),
            recipe_binding: "product_recipe".to_owned(),
            product_name: "runtime".to_owned(),
            parameters: parameters.clone(),
        };
        let relationship = ProductRelationship {
            name: "runtime_to_verifier".to_owned(),
            producer: producer.clone(),
            consumer: ProductRelationshipConsumer {
                canonical_ref: "tool:test/verifier".to_owned(),
                declaration_id: "subject".to_owned(),
            },
            required_product: ProductRelationshipRequiredProduct {
                shape: ProductShape::Tree,
                storage: ProductStorage::Content,
                bounds: ProductBounds {
                    maximum_entries: 8,
                    maximum_depth: 4,
                    maximum_file_bytes: 1024,
                    maximum_total_bytes: 4096,
                },
            },
            qualification: ProductRelationshipQualification {
                policy_ref: None,
                required_claims: Vec::new(),
            },
        };
        ResolvedExternalProductSelection {
            schema: RESOLVED_EXTERNAL_PRODUCT_SELECTION_SCHEMA.to_owned(),
            declaration_id: "subject".to_owned(),
            relationship_name: relationship.name.clone(),
            relationship_ref: "config:test/recipe".to_owned(),
            relationship_raw_content_digest: "1".repeat(64),
            relationship_project_dependent: false,
            relationship,
            witness_hash: "2".repeat(64),
            witness_source: ProductWitnessSource::LocalCapture {},
            witness_coordinate: ProductCaptureCoordinate {
                owner_principal: format!("fp:{}", "3".repeat(64)),
                chain_root_id: "T-producer-root".to_owned(),
                thread_id: "T-producer-terminal".to_owned(),
                recipe_binding: producer.recipe_binding.clone(),
                product_name: producer.product_name.clone(),
            },
            qualification: None,
            producer: ProductProducerAdmission {
                canonical_ref: producer.canonical_ref,
                effective_definition_digest: "4".repeat(64),
                exact_program_hash: "5".repeat(64),
                producer_project_snapshot_hash: "6".repeat(64),
                launch_authority_digest: "7".repeat(64),
                admitted_parameters_digest: canonical_value_digest(&parameters).unwrap(),
            },
            owner_principal: format!("fp:{}", "3".repeat(64)),
            consumer_source: ResolvedProductConsumerSource::InstalledBundle {
                consumer_ref: "tool:test/verifier".to_owned(),
                publisher_fingerprint: "8".repeat(64),
            },
            pre_selection_effective_definition_digest: "9".repeat(64),
            manifest_hash: "a".repeat(64),
            manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
            declaration: ResolvedProductDeclaration {
                id: "subject".to_owned(),
                kind: ExternalContentKind::Tree,
                manifest_hash: "a".repeat(64),
                mount_root: ExternalContentMountRoot::ExecutionRuntime,
                mount: "qualification/subject".to_owned(),
            },
            remote_testimony: None,
        }
    }

    #[test]
    fn qualification_request_is_closed_and_coordinate_only() {
        request().validate().unwrap();
        let value = serde_json::to_value(request()).unwrap();
        serde_json::from_value::<ProductQualificationRequest>(value.clone()).unwrap();
        let mut missing_source = value.clone();
        missing_source
            .as_object_mut()
            .unwrap()
            .remove("witness_source");
        assert!(serde_json::from_value::<ProductQualificationRequest>(missing_source).is_err());
        let mut restated = value;
        restated["claims"] = serde_json::json!(["compatible"]);
        assert!(serde_json::from_value::<ProductQualificationRequest>(restated).is_err());

        let mut invalid = request();
        invalid.witness_hash = "A".repeat(64);
        assert!(invalid.validate().is_err());
        let mut invalid = request();
        invalid.relationship_name.clear();
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn qualification_command_requires_explicit_product_source() {
        let command: ryeos_runtime::command::CommandDef =
            serde_yaml::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/core/.ryeos/node/commands/external-content-qualify-product.yaml"
            )))
            .unwrap();
        let service: serde_json::Value = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/services/external-content/qualify-product.yaml"
        )))
        .unwrap();
        let contract =
            ryeos_runtime::command::InvocationInputContract::from_lightweight_schema_value(
                &service["schema"],
            )
            .unwrap()
            .unwrap();
        let expected = request();
        let bound = ryeos_runtime::arg_binder::bind_argv_with_command_and_contract(
            &[
                expected.witness_hash.clone(),
                r#"{"kind":"local_capture"}"#.to_owned(),
                expected.relationship_name.clone(),
                expected.verifier_chain_root_id.clone(),
                expected.verifier_thread_id.clone(),
            ],
            Some(&command),
            Some(&contract),
        )
        .unwrap();
        let decoded = serde_json::from_value::<ProductQualificationRequest>(bound).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }

    #[test]
    fn verifier_subject_must_be_the_exact_fixed_pin() {
        let manifest = "b".repeat(64);
        require_exact_pinned_subject(
            &realizations(ExternalContentMode::Pinned, manifest.clone()),
            "subject",
            &manifest,
            ProductShape::Tree,
            3,
            7,
        )
        .unwrap();

        for (set, id, hash, shape, entries, bytes) in [
            (
                realizations(ExternalContentMode::Captured, manifest.clone()),
                "subject",
                manifest.clone(),
                ProductShape::Tree,
                3,
                7,
            ),
            (
                realizations(ExternalContentMode::Pinned, manifest.clone()),
                "different",
                manifest.clone(),
                ProductShape::Tree,
                3,
                7,
            ),
            (
                realizations(ExternalContentMode::Pinned, manifest.clone()),
                "subject",
                "c".repeat(64),
                ProductShape::Tree,
                3,
                7,
            ),
            (
                realizations(ExternalContentMode::Pinned, manifest.clone()),
                "subject",
                manifest.clone(),
                ProductShape::File,
                3,
                7,
            ),
            (
                realizations(ExternalContentMode::Pinned, manifest.clone()),
                "subject",
                manifest.clone(),
                ProductShape::Tree,
                4,
                7,
            ),
            (
                realizations(ExternalContentMode::Pinned, manifest.clone()),
                "subject",
                manifest,
                ProductShape::Tree,
                3,
                8,
            ),
        ] {
            assert!(require_exact_pinned_subject(&set, id, &hash, shape, entries, bytes).is_err());
        }
    }

    #[test]
    fn verifier_terminal_refuses_an_authoritatively_observed_successor() {
        let (request, root, terminal, operator) = verifier_terminal_fixture();
        authorize_verifier_terminal(&root, &terminal, false, &request, &operator).unwrap();
        assert!(authorize_verifier_terminal(&root, &terminal, true, &request, &operator).is_err());
    }

    #[test]
    fn verifier_terminal_requires_exact_owner_coordinate_and_success() {
        let (request, root, terminal, operator) = verifier_terminal_fixture();
        authorize_verifier_terminal(&root, &terminal, false, &request, &operator).unwrap();

        let mut changed = root.clone();
        changed.thread_id = "T-other-root".to_owned();
        assert!(
            authorize_verifier_terminal(&changed, &terminal, false, &request, &operator,).is_err()
        );
        changed = root.clone();
        changed.chain_root_id = "T-other-root".to_owned();
        assert!(
            authorize_verifier_terminal(&changed, &terminal, false, &request, &operator,).is_err()
        );
        changed = root.clone();
        changed.requested_by = Some(format!("fp:{}", "8".repeat(64)));
        assert!(
            authorize_verifier_terminal(&changed, &terminal, false, &request, &operator,).is_err()
        );

        for mutate in [
            (|snapshot: &mut ThreadSnapshot| snapshot.chain_root_id = "T-other-root".to_owned())
                as fn(&mut ThreadSnapshot),
            |snapshot| snapshot.thread_id = "T-other-terminal".to_owned(),
            |snapshot| snapshot.requested_by = Some(format!("fp:{}", "8".repeat(64))),
            |snapshot| snapshot.status = ThreadStatus::Running,
            |snapshot| snapshot.error = Some(serde_json::json!({"error": "failed"})),
            |snapshot| snapshot.finished_at = None,
            |snapshot| snapshot.admitted_launch_capsule_hash = None,
            |snapshot| snapshot.result = None,
        ] {
            let mut changed = terminal.clone();
            mutate(&mut changed);
            assert!(
                authorize_verifier_terminal(&root, &changed, false, &request, &operator,).is_err()
            );
        }
    }

    #[test]
    fn terminal_result_is_the_typed_inner_payload() {
        let manifest = "d".repeat(64);
        let value = serde_json::json!({
            "schema": ryeos_state::external_content::products::qualification::PRODUCT_QUALIFICATION_RESULT_SCHEMA,
            "subject_manifest_hash": manifest,
            "claims": ["compatible"],
            "probe_evidence": {"format": "elf"},
        });
        ProductQualificationResult::from_value(&value).unwrap();
        assert!(
            ProductQualificationResult::from_value(&serde_json::json!({
                "status": "completed",
                "result": value,
            }))
            .is_err()
        );
    }

    #[test]
    fn current_verifier_lane_refuses_unreproduced_launch_projections() {
        let mut derived = std::collections::HashMap::new();
        derived.insert("authored_extension".to_owned(), serde_json::json!({"v": 1}));
        derived.insert(
            ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
            serde_json::json!([]),
        );
        require_reproducible_current_verifier_lane(&derived, false).unwrap();

        let mut source_closed = derived.clone();
        source_closed.insert(
            ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY.to_owned(),
            serde_json::json!({"binding_hash": "retained"}),
        );
        require_reproducible_current_verifier_lane(&source_closed, false).unwrap();

        let mut unsupported = derived.clone();
        unsupported.insert(
            ryeos_engine::content_dependencies::EFFECTIVE_CONTENT_DEPENDENCIES_DERIVED_KEY
                .to_owned(),
            serde_json::json!({}),
        );
        assert!(require_reproducible_current_verifier_lane(&unsupported, true).is_err());

        let mut effect_validated = derived.clone();
        effect_validated.insert(
            ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY.to_owned(),
            serde_json::json!([]),
        );
        require_reproducible_current_verifier_lane(&effect_validated, true).unwrap();

        let mut selected = derived;
        selected.insert(
            ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY.to_owned(),
            serde_json::json!({}),
        );
        assert!(require_reproducible_current_verifier_lane(&selected, false).is_err());
        require_reproducible_current_verifier_lane(&selected, true).unwrap();

        let hook_plan = |space: &str, trust: &str| {
            serde_json::json!({
                "schema": ryeos_engine::hooks::EFFECTIVE_HOOK_PLAN_SCHEMA,
                "owner_kind": "graph",
                "event_contracts": {
                    "completed": {
                        "context_contract": {
                            "schema": ryeos_engine::hooks::HOOK_CONTEXT_SCHEMA,
                            "allowed_roots": ["event"]
                        },
                        "allowed_results": ["observation"]
                    }
                },
                "authored": {"hooks": [], "dispatch_caps": []},
                "builtin": {"hooks": [], "dispatch_caps": []},
                "infrastructure": {"hooks": [], "dispatch_caps": []},
                "context": {"hooks": [], "dispatch_caps": []},
                "node": {"hooks": [], "dispatch_caps": []},
                "project": {"hooks": [], "dispatch_caps": []},
                "sources": [{
                    "layer": if space == "project" { "project" } else { "builtin" },
                    "canonical_ref": "config:test/hooks",
                    "source_space": space,
                    "trust_class": trust,
                    "signer_fingerprint": "a".repeat(64),
                    "source_raw_content_digest": "b".repeat(64)
                }]
            })
        };
        let mut bundle_hooks = source_closed.clone();
        bundle_hooks.insert(
            ryeos_engine::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY.to_owned(),
            hook_plan("bundle", "trusted_bundle"),
        );
        require_reproducible_current_verifier_lane(&bundle_hooks, false).unwrap();
        bundle_hooks.insert(
            ryeos_engine::hooks::EFFECTIVE_HOOK_PLAN_DERIVED_KEY.to_owned(),
            hook_plan("project", "trusted_project"),
        );
        assert!(require_reproducible_current_verifier_lane(&bundle_hooks, false).is_err());
    }

    #[test]
    fn selected_verifier_preview_preserves_the_signed_kind_ceiling() {
        let contract = ryeos_engine::kind_registry::KindExternalContentDecl {
            realization_derived: EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
            allowed_roots: vec!["project".to_owned()],
            allowed_mount_roots: vec![ExternalContentMountRoot::ExecutionRuntime],
            max_declarations: 7,
            large_content: Some(ryeos_engine::kind_registry::KindLargeContentGrant {
                max_total_bytes: Some(4096),
            }),
        };
        let policy = selected_verifier_preview_policy(&contract).unwrap();
        assert_eq!(policy.max_declarations, 7);
        assert_eq!(
            policy.allowed_mount_roots,
            vec![ExternalContentMountRoot::ExecutionRuntime]
        );
        assert_eq!(policy.large_content_max_total_bytes, Some(4096));

        let mut unrepresentable = contract;
        unrepresentable.max_declarations = usize::from(u16::MAX) + 1;
        assert!(selected_verifier_preview_policy(&unrepresentable).is_err());
    }

    #[test]
    fn current_selected_verifier_preserves_its_admitted_binding_authority() {
        let projectless = SubjectResolutionAuthority::Projectless;
        let pinned = SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "a".repeat(64),
        };
        assert_eq!(
            current_verifier_binding_subject_authority(Some(&pinned), &projectless),
            &pinned
        );
        assert_eq!(
            current_verifier_binding_subject_authority(None, &projectless),
            &projectless
        );
    }

    #[test]
    fn dynamic_verifier_subject_requires_exact_unqualified_root_selector() {
        assert_eq!(
            match_retained_verifier_root_selections(&[], None, "subject").unwrap(),
            (Vec::new(), None)
        );
        let selected = root_selection();
        selected.validate().unwrap();
        let retained = ResolvedExternalProductSelections::new(BTreeMap::from([(
            selected.declaration_id.clone(),
            selected.clone(),
        )]))
        .unwrap();
        let root = ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: selected.declaration_id.clone(),
                witness_hash: selected.witness_hash.clone(),
                witness_source: selected.witness_source.clone(),
                qualification_hash: None,
                remote_testimony: None,
            },
        };
        let subject = "subject";
        let (selectors, proved) = match_retained_verifier_root_selections(
            std::slice::from_ref(&root),
            Some(retained.clone()),
            subject,
        )
        .unwrap();
        assert_eq!(selectors, vec![root.selection.clone()]);
        assert_eq!(proved, Some(retained.clone()));

        let mut dependency = root.clone();
        dependency.target = ProductSelectionTarget::ContentDependency {
            binding: "verifier_input".to_owned(),
        };
        assert!(match_retained_verifier_root_selections(
            &[dependency],
            Some(retained.clone()),
            subject,
        )
        .is_err());
        assert!(
            match_retained_verifier_root_selections(std::slice::from_ref(&root), None, subject)
                .is_err()
        );
        assert!(
            match_retained_verifier_root_selections(&[], Some(retained.clone()), subject).is_err()
        );

        let mut contradicted = root.clone();
        contradicted.selection.witness_hash = "b".repeat(64);
        assert!(
            match_retained_verifier_root_selections(
                &[contradicted],
                Some(retained.clone()),
                subject,
            )
            .is_err()
        );

        let mut qualified = root;
        qualified.selection.qualification_hash = Some("f".repeat(64));
        assert!(
            match_retained_verifier_root_selections(&[qualified], Some(retained), subject).is_err()
        );
    }

    #[test]
    fn verifier_preserves_auxiliary_root_product_selections() {
        let subject = root_selection();
        let mut auxiliary = root_selection();
        auxiliary.declaration_id = "tools".to_owned();
        auxiliary.relationship_name = "tools_to_verifier".to_owned();
        auxiliary.relationship.name = auxiliary.relationship_name.clone();
        auxiliary.relationship.consumer.declaration_id = auxiliary.declaration_id.clone();
        auxiliary.witness_hash = "b".repeat(64);
        auxiliary.declaration.id = auxiliary.declaration_id.clone();
        auxiliary.declaration.mount = "qualification/tools".to_owned();
        subject.validate().unwrap();
        auxiliary.validate().unwrap();
        let retained = ResolvedExternalProductSelections::new(BTreeMap::from([
            (subject.declaration_id.clone(), subject.clone()),
            (auxiliary.declaration_id.clone(), auxiliary.clone()),
        ]))
        .unwrap();
        let selector = |selected: &ResolvedExternalProductSelection| ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: selected.declaration_id.clone(),
                witness_hash: selected.witness_hash.clone(),
                witness_source: selected.witness_source.clone(),
                qualification_hash: None,
                remote_testimony: None,
            },
        };
        let inputs = [selector(&subject), selector(&auxiliary)];
        let (selectors, recovered) =
            match_retained_verifier_root_selections(&inputs, Some(retained.clone()), "subject")
                .unwrap();
        assert_eq!(
            selectors,
            inputs
                .iter()
                .map(|input| input.selection.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(recovered, Some(retained.clone()));

        let mut mismatched = inputs.clone();
        mismatched[1].selection.witness_source = ProductWitnessSource::Received {
            acceptance_hash: "c".repeat(64),
        };
        assert!(
            match_retained_verifier_root_selections(&mismatched, Some(retained.clone()), "subject")
                .is_err()
        );

        let mut mismatched = inputs;
        mismatched[1].selection.witness_hash = "c".repeat(64);
        assert!(
            match_retained_verifier_root_selections(&mismatched, Some(retained), "subject")
                .is_err()
        );
    }
}

#[cfg(test)]
mod probe_lane_tests {
    use super::*;
    use ryeos_state::external_content::qualification_purpose::QualificationRemoteUse;
    use ryeos_state::external_execution::admission::ExternalCandidateQualificationUse;

    fn worker_use() -> ExternalCandidateQualificationUse {
        ExternalCandidateQualificationUse {
            schema: "fixture".into(),
            requirement_digest: "a".repeat(64),
            profile_hash: "b".repeat(64),
            source_binding_hash: "c".repeat(64),
            source_content_manifest_hash: "d".repeat(64),
            provider_executable_manifest_hash: "e".repeat(64),
            execution_environment_digest: "f".repeat(64),
        }
    }

    #[test]
    fn probe_inputs_refuse_a_worker_use_and_worker_inputs_refuse_a_probe_use() {
        let qualified = worker_use();
        let input = serde_json::json!({"probe": "a"});
        let worker = QualificationRemoteUse::Worker {
            qualified_use: &qualified,
        };
        let probe = QualificationRemoteUse::Probe { input: &input };
        require_worker_use(&worker).unwrap();
        assert!(require_worker_use(&probe).is_err());
        assert_eq!(require_probe_use(probe).unwrap(), &input);
        assert!(require_probe_use(worker).is_err());
    }

    #[test]
    fn the_two_lanes_bind_different_use_digests() {
        let qualified = worker_use();
        let input = serde_json::json!({"probe": "a"});
        let worker = QualificationRemoteUse::Worker {
            qualified_use: &qualified,
        }
        .use_digest()
        .unwrap();
        let probe = QualificationRemoteUse::Probe { input: &input }
            .use_digest()
            .unwrap();
        assert_ne!(worker, probe);
        assert_eq!(probe, canonical_value_digest(&input).unwrap());
    }
}
