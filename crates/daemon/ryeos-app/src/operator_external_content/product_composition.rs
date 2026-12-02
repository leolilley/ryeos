//! Operator-selected build products admitted through ordinary content bindings.
//!
//! Signed source supplies the finite relationship. Invocation selectors choose
//! exact node testimony, never authority, a filesystem path, or an output digest.
//! Selection preserves the admitted execution owner across local and configured
//! remote ingress. Node-local precomposition cannot substitute another owner.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_engine::contracts::{ItemSpace, SubjectResolutionAuthority};
use ryeos_engine::external_content::{
    StandingRuntimeRealization, StandingRuntimeRealizations, StandingRuntimeSource,
    authored_external_content_shape, declaring_authority, insert_resolved_product_selections,
    insert_standing_runtime_realizations, pre_product_selection_consumer_digest,
    resolved_external_product_selections, standing_realization_key, standing_runtime_realizations,
};
use ryeos_engine::resolution::ResolutionOutput;
use ryeos_state::external_content::products::composition::{
    MAX_PRODUCT_SELECTION_INPUTS_BYTES, MAX_PRODUCT_SELECTIONS, ProductRelationships,
    ProductSelection, ResolvedExternalProductSelection, ResolvedExternalProductSelections,
    ResolvedProductConsumerSource, ResolvedProductDeclaration,
};
use ryeos_state::external_content::products::publication::ProductCaptureCoordinate;
use serde::{Deserialize, Serialize};

use super::{BindResponse, RetainedProductImportRequest};
use crate::handler_context::HandlerContext;
use crate::state::AppState;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;
use ryeos_node_runtime::node_policy::sections::runtime_products::{
    RuntimeProductEntry, RuntimeProductsPolicy, SlotSource,
};

use super::qualification_testimony::ProfileRuntimeAcceptance;

/// Root selector admission uses the already-admitted execution principal.
/// This does not import content or create bindings: explicit composition must
/// have completed before the ordinary realization owner can admit the launch.
pub fn admit_root_product_selections(
    state: &AppState,
    current_site_id: &str,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
    resolution: &mut ResolutionOutput,
    owner: Option<&str>,
    context: Option<&HandlerContext>,
    inputs: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    project_context_resolver: Option<
        &dyn super::product_qualification::QualificationProjectContextResolver,
    >,
    recovered: bool,
) -> anyhow::Result<()> {
    use ryeos_state::external_content::products::composition::ProductSelectionTarget;
    // Run before filtering root slots: a content-dependency-only selection is
    // also local to this serving node. Origin is not consulted: it identifies
    // the authenticated caller's provenance, not where these products reside.
    // Fresh and recovered callers pass the current site from admitted authority.
    if (!inputs.is_empty() || resolved_external_product_selections(resolution)?.is_some())
        && current_site_id != state.threads.site_id()
    {
        bail!("product-selected execution current site differs from the serving node");
    }
    let selectors = inputs
        .iter()
        .filter_map(|input| match &input.target {
            ProductSelectionTarget::Root {} => Some(input.selection.clone()),
            ProductSelectionTarget::ContentDependency { .. }
            | ProductSelectionTarget::ExecutionDependency { .. }
            | ProductSelectionTarget::WorkloadExecution { .. } => None,
        })
        .collect::<Vec<_>>();
    if selectors.is_empty() && resolved_external_product_selections(resolution)?.is_none() {
        return Ok(());
    }
    let owner =
        owner.ok_or_else(|| anyhow::anyhow!("root product selection has no admitted owner"))?;
    if recovered {
        verify_recovered_selections(state, resolution, subject, owner, &selectors)?;
        let kind =
            ryeos_engine::canonical_ref::CanonicalRef::parse(&resolution.root.resolved_ref)?.kind;
        let contract = engine
            .kinds
            .get(&kind)
            .and_then(|schema| schema.external_content_contract());
        let mut before_realization = resolution.clone();
        before_realization
            .composed
            .derived
            .remove(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY);
        ryeos_engine::external_content::effective_external_content_declarations(
            &before_realization,
            contract,
            declaring_authority(&before_realization)?,
        )?
        .context("retained root selections have no signed declaration")?;
        let realized = resolution
            .composed
            .derived
            .get(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
            .map(ryeos_engine::external_realization::RealizedExternalContentSet::from_value)
            .transpose()?
            .context("retained root selections have no admitted realizations")?;
        let selections = resolved_external_product_selections(resolution)?
            .context("retained root selection projection is absent")?;
        for (_, selected) in selections.iter() {
            if !realized.iter().any(|entry| {
                entry.id == selected.declaration_id
                    && entry.kind == selected.declaration.kind
                    && entry.mode == ryeos_engine::external_content::ExternalContentMode::Pinned
                    && entry.manifest_hash == selected.manifest_hash
                    && entry.mount_root == selected.declaration.mount_root
                    && entry.mount == selected.declaration.mount
            }) {
                bail!("retained root product realization contradicts its exact selected slot");
            }
        }
        Ok(())
    } else {
        let context = context.context("root product selection has no authenticated ingress")?;
        if context.fingerprint != owner {
            bail!("root product selection ingress differs from its admitted owner");
        }
        select_products_with_project_context_resolver(
            state,
            context,
            engine,
            roots,
            subject,
            resolution,
            &selectors,
            project_context_resolver,
        )?;
        Ok(())
    }
}

/// A slot-filled runtime slot has no source in the applied profile: neither a
/// `runtime_products` entry nor a `host_interpreter` line.
pub const RUNTIME_SLOT_SOURCE_UNSTATED: &str = "runtime_slot_source_unstated";
/// A recovered launch's recorded standing realization is not what the applied
/// profile and the current chain produce now.
pub const STANDING_REALIZATION_MISMATCH: &str = "standing_realization_mismatch";
/// A `realization:` command names a runtime slot with no standing realization
/// recorded for the launch.
pub const STANDING_REALIZATION_MISSING: &str = "standing_realization_missing";
/// A `realization:` command names a runtime slot the profile leaves to the
/// host interpreter.
pub const STANDING_REALIZATION_HOST_SLOT: &str = "standing_realization_host_slot";
/// A launch's standing realization was decided under a node policy generation
/// that is no longer the applied one, so it is not sealed.
pub const STANDING_REALIZATION_GENERATION_CHANGED: &str = "standing_realization_generation_changed";
/// A recovered launch records a standing realization but no realized set to
/// prove it against.
pub const STANDING_REALIZATION_SET_MISSING: &str = "standing_realization_set_missing";
/// A recovered launch's realized set lacks a pinned slot its standing record
/// names.
pub const STANDING_REALIZATION_SET_INCOMPLETE: &str = "standing_realization_set_incomplete";
/// A pinned slot's manifest is not retained, so it cannot be sealed.
pub const STANDING_REALIZATION_MANIFEST_NOT_RETAINED: &str =
    "standing_realization_manifest_not_retained";
/// A pinned slot's recorded kind or mount differs from the slot its runtime
/// declares.
pub const STANDING_REALIZATION_SLOT_DISAGREES: &str = "standing_realization_slot_disagrees";
/// An executor chain declares the same runtime slot twice.
pub const STANDING_RUNTIME_SLOT_DUPLICATED: &str = "standing_runtime_slot_duplicated";
/// An executor runtime declares product slots without trusted bundle signing.
pub const STANDING_RUNTIME_NOT_TRUSTED_BUNDLE: &str = "standing_runtime_not_trusted_bundle";
/// A `realization:` command in a tool that declares no realization names an
/// id no owner declares.
pub const REALIZATION_COMMAND_UNDECLARED: &str = "realization_command_undeclared";

/// A typed refusal about a runtime's standing realization. Its `code` is one of
/// the constants above; it travels as an `anyhow` cause and keeps its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingRealizationRefused {
    code: &'static str,
    message: String,
}

impl StandingRealizationRefused {
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for StandingRealizationRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for StandingRealizationRefused {}

pub fn standing_realization_refused(
    code: &'static str,
    message: impl Into<String>,
) -> anyhow::Error {
    anyhow::Error::new(StandingRealizationRefused {
        code,
        message: message.into(),
    })
}

/// One product slot a bundle runtime in the executor chain declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingRuntimeSlot {
    pub runtime_ref: String,
    pub slot_id: String,
    pub kind: ryeos_engine::external_content::ExternalContentKind,
    pub mount_root: ryeos_engine::external_content::ExternalContentMountRoot,
    pub mount: String,
}

/// The slots one chain element declares, once its declaring authority and kind
/// contract admit them. A runtime from any source but a signed bundle, or one
/// whose signature does not verify as trusted bundle content, is refused.
pub fn standing_slots_of_declarer(
    declarer: &ryeos_engine::launch::plan_builder::ChainSlotDeclarer,
    contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
) -> anyhow::Result<Vec<StandingRuntimeSlot>> {
    let authority = ryeos_engine::external_content::runtime_declaring_authority(
        &declarer.source_root,
        declarer.source_space,
    )?;
    if declarer.trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle {
        return Err(standing_realization_refused(
            STANDING_RUNTIME_NOT_TRUSTED_BUNDLE,
            format!(
                "executor runtime `{}` declares product slots without trusted bundle signing",
                declarer.resolved_ref
            ),
        ));
    }
    let shape = authored_external_content_shape(&declarer.authored, contract, authority)?
        .with_context(|| {
            format!(
                "executor runtime `{}` declares no external content",
                declarer.resolved_ref
            )
        })?;
    Ok(shape
        .product_slots
        .into_iter()
        .map(|slot| StandingRuntimeSlot {
            runtime_ref: declarer.resolved_ref.clone(),
            slot_id: slot.id,
            kind: slot.kind,
            mount_root: slot.mount_root,
            mount: slot.mount,
        })
        .collect())
}

/// Decide the standing record from the applied profile, the chain's slots and a
/// verifier for an entry's current acceptance. Pure over those inputs: it reads
/// no state itself. A launch whose chain has no slot has no record.
pub fn decide_standing_runtime_products(
    slots: &[StandingRuntimeSlot],
    policy: &RuntimeProductsPolicy,
    generation_digest: &str,
    verify: &mut dyn FnMut(
        &StandingRuntimeSlot,
        &RuntimeProductEntry,
    ) -> anyhow::Result<ProfileRuntimeAcceptance>,
) -> anyhow::Result<Option<StandingRuntimeRealizations>> {
    if slots.is_empty() {
        return Ok(None);
    }
    let mut realizations = BTreeMap::new();
    for slot in slots {
        let source = match policy.slot_source(&slot.runtime_ref, &slot.slot_id) {
            SlotSource::Unstated => {
                return Err(standing_realization_refused(
                    RUNTIME_SLOT_SOURCE_UNSTATED,
                    format!(
                        "the applied node profile states neither a runtime_products entry nor a host_interpreter line for slot `{}` of `{}`",
                        slot.slot_id, slot.runtime_ref
                    ),
                ));
            }
            SlotSource::HostInterpreter => StandingRuntimeSource::Host,
            SlotSource::Entry(entry) => {
                let accepted = verify(slot, entry)?;
                StandingRuntimeSource::Pinned {
                    acceptance_hash: accepted.acceptance_hash,
                    manifest_hash: accepted.manifest_hash,
                    qualification_hash: accepted.qualification_hash,
                    product_witness_hash: accepted.product_witness_hash,
                    entry_digest: ryeos_state::objects::canonical_value_digest(
                        &serde_json::to_value(entry)?,
                    )?,
                    generation_digest: generation_digest.to_owned(),
                    kind: slot.kind,
                    mount_root: slot.mount_root,
                    mount: slot.mount.clone(),
                }
            }
        };
        if realizations
            .insert(
                standing_realization_key(&slot.runtime_ref, &slot.slot_id),
                StandingRuntimeRealization { source },
            )
            .is_some()
        {
            return Err(standing_realization_refused(
                STANDING_RUNTIME_SLOT_DUPLICATED,
                format!(
                    "slot `{}` of `{}` is declared twice in one executor chain",
                    slot.slot_id, slot.runtime_ref
                ),
            ));
        }
    }
    StandingRuntimeRealizations::new(realizations).map(Some)
}

/// Compare a recovered launch's recorded standing realization with the one the
/// applied generation produces now. Any difference, including a record present
/// where none is produced and the reverse, refuses; nothing passes silently.
pub fn require_standing_realizations_unchanged(
    thread_id: &str,
    recorded: anyhow::Result<Option<StandingRuntimeRealizations>>,
    recomputed: Option<&StandingRuntimeRealizations>,
) -> anyhow::Result<()> {
    let unchanged = matches!(&recorded, Ok(recorded) if recorded.as_ref() == recomputed);
    if unchanged {
        return Ok(());
    }
    Err(standing_realization_refused(
        STANDING_REALIZATION_MISMATCH,
        format!(
            "standing realization mismatch for launch {thread_id}: end the launch and start it again"
        ),
    ))
}

/// Whether an admission computes the standing realization fresh, or recovers a
/// launch and must find the recorded one unchanged.
#[derive(Debug, Clone, Copy)]
pub enum StandingAdmission<'a> {
    Fresh,
    Recovered { thread_id: &'a str },
}

/// Compute the standing realization of every bundle runtime slot in the
/// launch's executor chain and record it where the effective definition digest
/// commits to it. Runs beside `admit_root_product_selections`, before any
/// digest of the resolution is taken. A chain with no slot-declaring runtime
/// records nothing. Calls handler processes: run it unguarded.
#[allow(clippy::too_many_arguments)]
pub fn admit_standing_runtime_products(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    parsers: &ryeos_engine::parsers::ParserDispatcher,
    trust_store: &ryeos_engine::trust::TrustStore,
    project: Option<(
        &std::path::Path,
        &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    )>,
    resolution: &mut ResolutionOutput,
    admission: StandingAdmission<'_>,
) -> anyhow::Result<()> {
    let slots = chain_standing_slots(engine, roots, parsers, trust_store, project, resolution)?;
    let recomputed = if slots.is_empty() {
        None
    } else {
        let policy = state.node_policy.require::<RuntimeProductsPolicy>()?;
        let generation = state.node_policy.generation_digest();
        let now = lillux::time::iso8601_now();
        decide_standing_runtime_products(&slots, policy, generation, &mut |slot, entry| {
            super::qualification_testimony::verify_current_profile_runtime_acceptance(
                state,
                &slot.runtime_ref,
                &slot.slot_id,
                entry,
                &now,
            )
        })?
    };
    match admission {
        StandingAdmission::Fresh => match recomputed {
            Some(record) => insert_standing_runtime_realizations(resolution, record),
            None => Ok(()),
        },
        StandingAdmission::Recovered { thread_id } => require_standing_realizations_unchanged(
            thread_id,
            standing_runtime_realizations(resolution),
            recomputed.as_ref(),
        ),
    }
}

/// The product slots of the runtimes in the root's executor chain, found the
/// way the source policy and the compiled plan find that chain.
fn chain_standing_slots(
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    parsers: &ryeos_engine::parsers::ParserDispatcher,
    trust_store: &ryeos_engine::trust::TrustStore,
    project: Option<(
        &std::path::Path,
        &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    )>,
    resolution: &ResolutionOutput,
) -> anyhow::Result<Vec<StandingRuntimeSlot>> {
    let Some(executor_id) = resolution
        .composed
        .composed
        .get("executor_id")
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(Vec::new());
    };
    let root_kind =
        ryeos_engine::canonical_ref::CanonicalRef::parse(&resolution.root.resolved_ref)?.kind;
    let declarers = ryeos_engine::launch::plan_builder::resolve_executor_chain_slot_declarers(
        executor_id,
        &resolution.root.source_path,
        &root_kind,
        &engine.kinds,
        parsers,
        roots,
        trust_store,
        &engine.node_trust_store,
        project,
    )?;
    let mut slots = Vec::new();
    for declarer in &declarers {
        let contract = engine
            .kinds
            .get(&declarer.kind)
            .and_then(|schema| schema.external_content_contract());
        slots.extend(standing_slots_of_declarer(declarer, contract)?);
    }
    Ok(slots)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRetainedProductsRequest {
    pub consumer_ref: String,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub project_context: Option<ProductCompositionProjectContext>,
    pub selections: Vec<ProductSelection>,
    pub maximum_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductCompositionProjectContext {
    pub snapshot_hash: String,
}

fn deserialize_required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl ComposeRetainedProductsRequest {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_selection_batch(&self.selections)?;
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&self.consumer_ref)?;
        if canonical.to_string() != self.consumer_ref || canonical.suffix.is_some() {
            bail!("product composition requires an exact canonical consumer ref");
        }
        if let Some(project) = &self.project_context
            && (!lillux::valid_hash(&project.snapshot_hash)
                || project
                    .snapshot_hash
                    .bytes()
                    .any(|b| b.is_ascii_uppercase()))
        {
            bail!("product composition context requires an exact canonical snapshot");
        }
        if self.maximum_bytes == 0 {
            bail!("product composition requires a positive aggregate import bound");
        }
        Ok(())
    }

    pub fn subject_resolution_authority(&self) -> SubjectResolutionAuthority {
        match &self.project_context {
            Some(project) => SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: project.snapshot_hash.clone(),
            },
            None => SubjectResolutionAuthority::Projectless,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRetainedProductsResponse {
    pub consumer: ryeos_state::objects::ExternalContentConsumerAuthority,
    pub project_context: Option<ProductCompositionProjectContext>,
    pub pre_selection_effective_definition_digest: String,
    pub selected_effective_definition_digest: String,
    pub selections: Vec<ProductSelection>,
    /// Exact admitted semantic identity per consumer slot. These measurements
    /// support binding authoring; launch still verifies the full retained proof.
    pub selection_identity_digests: BTreeMap<String, String>,
    pub bindings: Vec<ProductCompositionBinding>,
}

fn selection_identity_digests(
    selections: &ResolvedExternalProductSelections,
) -> anyhow::Result<BTreeMap<String, String>> {
    selections.validate()?;
    selections
        .iter()
        .map(|(id, selection)| Ok((id.clone(), selection.semantic_identity_digest()?)))
        .collect()
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProductCompositionBinding {
    pub declaration_ids: Vec<String>,
    pub manifest_kind: String,
    pub manifest_hash: String,
    pub total_bytes: u64,
    pub binding: BindResponse,
}

pub(super) fn validate_selection_batch(selectors: &[ProductSelection]) -> anyhow::Result<()> {
    if selectors.is_empty()
        || selectors.len() > MAX_PRODUCT_SELECTIONS
        || lillux::canonical_json(&serde_json::to_value(selectors)?)?.len()
            > MAX_PRODUCT_SELECTION_INPUTS_BYTES
    {
        bail!("product selections exceed the bounded nonempty batch contract");
    }
    for selector in selectors {
        selector.validate()?;
    }
    if selectors
        .windows(2)
        .any(|pair| pair[0].declaration_id >= pair[1].declaration_id)
    {
        bail!("product selections must have unique declaration IDs in canonical order");
    }
    Ok(())
}

/// Verify a complete selection against the exact request engine's source view.
/// This is synchronous CPU/CAS work; operator API calls run it on a blocking
/// worker. It grants no import or binding authority during launch preparation.
pub fn select_products(
    state: &AppState,
    context: &HandlerContext,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
    resolution: &mut ResolutionOutput,
    selectors: &[ProductSelection],
) -> anyhow::Result<ResolvedExternalProductSelections> {
    select_products_with_project_context_resolver(
        state, context, engine, roots, subject, resolution, selectors, None,
    )
}

pub fn select_products_with_project_context_resolver(
    state: &AppState,
    context: &HandlerContext,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
    resolution: &mut ResolutionOutput,
    selectors: &[ProductSelection],
    project_context_resolver: Option<
        &dyn super::product_qualification::QualificationProjectContextResolver,
    >,
) -> anyhow::Result<ResolvedExternalProductSelections> {
    select_products_verified(
        state,
        context,
        engine,
        roots,
        subject,
        resolution,
        selectors,
        project_context_resolver,
    )
    .map(|(selections, _)| selections)
}

fn select_products_verified(
    state: &AppState,
    context: &HandlerContext,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
    resolution: &mut ResolutionOutput,
    selectors: &[ProductSelection],
    project_context_resolver: Option<
        &dyn super::product_qualification::QualificationProjectContextResolver,
    >,
) -> anyhow::Result<(
    ResolvedExternalProductSelections,
    BTreeMap<String, ryeos_state::external_content::products::publication::VerifiedProductWitness>,
)> {
    crate::operator_authority::require_admitted_operator(state, context)?;
    validate_selection_batch(selectors)?;
    let canonical =
        ryeos_engine::canonical_ref::CanonicalRef::parse(&resolution.root.resolved_ref)?;
    let contract = engine
        .kinds
        .get(&canonical.kind)
        .and_then(|kind| kind.external_content_contract())
        .context("product consumer has no signed external-content contract")?;
    let shape = authored_external_content_shape(
        &resolution.composed.composed,
        Some(contract),
        declaring_authority(resolution)?,
    )?
    .context("product consumer has no signed content declarations")?;
    if shape.product_slots.len() != selectors.len()
        || shape.product_slots.iter().any(|slot| {
            !selectors
                .iter()
                .any(|selector| selector.declaration_id == slot.id)
        })
    {
        bail!("product selections do not exactly cover the signed consumer slots");
    }
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    // Relationship, policy and verifier resolution start handler processes,
    // so no CAS guard spans the batch. Each witness, manifest-bound and
    // qualification read runs in its own guarded segment, and a qualified
    // selection is re-read as current after its verifier is re-resolved.
    super::product_qualification::require_unguarded_resolution("product selection")?;
    let authority = state.state_store.pinned_state_authority()?;
    let mut proofs = BTreeMap::new();
    let mut witnesses = BTreeMap::new();
    for selector in selectors {
        let witness = super::product_qualification::with_state_guard(&authority, |guard| {
            super::product_receipt::load_product_source(
                state,
                &authority,
                guard,
                limits,
                &context.fingerprint,
                &selector.witness_hash,
                &selector.witness_source,
                super::product_receipt::ProductSourceVerification::Fresh,
            )
        })?;
        let selection = select_verified_product(
            state,
            context,
            engine,
            roots,
            subject,
            resolution,
            selector,
            &authority,
            &witness,
            limits,
            project_context_resolver,
        )?;
        proofs.insert(selector.declaration_id.clone(), selection);
        witnesses.insert(selector.declaration_id.clone(), witness);
    }
    let proofs = ResolvedExternalProductSelections::new(proofs)?;
    insert_resolved_product_selections(resolution, proofs.clone(), contract)?;
    Ok((proofs, witnesses))
}

/// Prove the entire batch and aggregate bound before staging any manifest.
/// Each ordinary import authenticates the exact selected witness again while
/// holding its publication guard; binding uses the already checked full D1.
pub fn select_and_import_products(
    state: Arc<AppState>,
    context: HandlerContext,
    request: &ComposeRetainedProductsRequest,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    resolution: &mut ResolutionOutput,
    project_context_resolver: Option<
        &dyn super::product_qualification::QualificationProjectContextResolver,
    >,
) -> anyhow::Result<PreparedProductImports> {
    request.validate()?;
    if resolution.root.resolved_ref != request.consumer_ref {
        bail!("product composition resolution disagrees with its requested consumer");
    }
    let subject = request.subject_resolution_authority();
    let d0 = pre_product_selection_consumer_digest(resolution)?;
    let (proofs, witnesses) = select_products_verified(
        &state,
        &context,
        engine,
        roots,
        &subject,
        resolution,
        &request.selections,
        project_context_resolver,
    )?;
    let import_policy = state.node_policy.require::<ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord>()?;
    if request.maximum_bytes > import_policy.limits.max_total_bytes {
        bail!("product batch import ceiling exceeds node policy");
    }
    let manifests = manifest_groups(&witnesses, request.maximum_bytes)?;
    let mut imports = Vec::with_capacity(manifests.len());
    for ((kind, hash), (declaration_ids, total_bytes)) in manifests {
        let selector = request
            .selections
            .iter()
            .find(|selector| selector.declaration_id == declaration_ids[0])
            .context("prepared product manifest lost its selector")?;
        let expected = proofs
            .get(&selector.declaration_id)
            .context("prepared product proof disappeared")?;
        let (imported, ()) = super::retained_product::import_with_verified(
            Arc::clone(&state),
            context.clone(),
            RetainedProductImportRequest {
                witness_hash: selector.witness_hash.clone(),
                witness_source: selector.witness_source.clone(),
                maximum_bytes: request.maximum_bytes,
            },
            |_, _, witness, _| {
                verify_witness_projection(expected, witness)?;
                Ok(())
            },
        )?;
        if imported.manifest_kind != kind
            || imported.manifest_hash != hash
            || imported.total_bytes != total_bytes
        {
            bail!("fresh product import contradicts the verified batch");
        }
        imports.push((declaration_ids, imported));
    }
    Ok(PreparedProductImports {
        request_digest: lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(request)?)?.as_bytes(),
        ),
        d0,
        selections: proofs,
        imports,
    })
}

/// Private fields prevent caller-authored imports or projections from becoming
/// a prepared batch. Ordinary durable stages retain bytes between preparation
/// and the existing per-manifest binding transactions.
pub struct PreparedProductImports {
    request_digest: String,
    d0: String,
    selections: ResolvedExternalProductSelections,
    imports: Vec<(Vec<String>, super::ImportResponse)>,
}

/// Relationship lookup uses the already-admitted source generation even when
/// execution has a writable COW realization. It does not change the consumer's
/// Bundle/Project source identity or promote a live path into pinned authority.
fn relationship_resolution_request(
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
    relationship_ref: &str,
) -> anyhow::Result<ryeos_engine::engine::EffectiveItemRequest> {
    let project_root = match subject {
        SubjectResolutionAuthority::PinnedGeneration { .. }
        | SubjectResolutionAuthority::CowWorkspace { .. } => Some(
            roots
                .authoritative_project_root()?
                .context("product selection lost its admitted pinned context")?
                .to_path_buf(),
        ),
        SubjectResolutionAuthority::Projectless => None,
        SubjectResolutionAuthority::LiveFs => {
            bail!("product composition requires pinned or explicitly projectless resolution")
        }
    };
    Ok(ryeos_engine::engine::EffectiveItemRequest {
        logical_project: roots.logical_project.clone(),
        item_ref: ryeos_engine::canonical_ref::CanonicalRef::parse(relationship_ref)?,
        expected_kind: Some("config".to_owned()),
        project_root,
        subject_resolution_authority: subject.clone(),
    })
}

fn select_verified_product(
    state: &AppState,
    context: &HandlerContext,
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
    resolution: &ResolutionOutput,
    selector: &ProductSelection,
    authority: &ryeos_state::PinnedStateAuthority,
    witness: &ryeos_state::external_content::products::publication::VerifiedProductWitness,
    closure_limits: ryeos_state::object_closure::ObjectClosureLimits,
    project_context_resolver: Option<
        &dyn super::product_qualification::QualificationProjectContextResolver,
    >,
) -> anyhow::Result<ResolvedExternalProductSelection> {
    selector.validate()?;
    if witness.attestation_hash != selector.witness_hash
        || witness.evidence.owner_principal != context.fingerprint
    {
        bail!("verified product does not match selected witness and owner");
    }
    let consumer_source = product_consumer_source(resolution, subject)?;
    let canonical =
        ryeos_engine::canonical_ref::CanonicalRef::parse(&resolution.root.resolved_ref)?;
    let contract = engine
        .kinds
        .get(&canonical.kind)
        .and_then(|kind| kind.external_content_contract())
        .context("product consumer has no signed external-content contract")?;
    let shape = authored_external_content_shape(
        &resolution.composed.composed,
        Some(contract),
        declaring_authority(resolution)?,
    )?
    .context("product consumer has no content declarations")?;
    let slot = shape
        .product_slots
        .iter()
        .find(|slot| slot.id == selector.declaration_id)
        .context("product selection does not name an authored consumer slot")?;
    let base_digest = pre_product_selection_consumer_digest(resolution)?;
    let relationship_resolution = engine.effective_resolution_output(
        relationship_resolution_request(roots, subject, &slot.relationship_ref)?,
    )?;
    if relationship_resolution.root.signer_fingerprint.is_none()
        || !matches!(
            relationship_resolution.effective_trust_class,
            ryeos_engine::resolution::TrustClass::TrustedProject
                | ryeos_engine::resolution::TrustClass::TrustedBundle
        )
        || !matches!(
            relationship_resolution.root.source_space,
            ItemSpace::Project | ItemSpace::Bundle
        )
    {
        bail!("product relationship requires currently trusted signed project or bundle source");
    }
    let relationships = ProductRelationships::from_value(
        relationship_resolution
            .composed
            .composed
            .get("product_relationships")
            .cloned()
            .context("signed relationship Config has no product_relationships")?,
    )?;
    let relationship = relationships
        .relationships
        .iter()
        .find(|value| value.name == slot.relationship)
        .context("signed product relationship is absent")?
        .clone();
    if relationship.consumer.canonical_ref != resolution.root.resolved_ref
        || relationship.consumer.declaration_id != selector.declaration_id
    {
        bail!("signed product relationship names a different consumer or slot");
    }
    let evidence = &witness.evidence;
    if relationship_resolution.root.resolved_ref != slot.relationship_ref {
        bail!("resolved product relationship disagrees with the exact signed consumer slot");
    }
    relationship.validate_compatible_product_evidence(evidence)?;
    let (qualification, remote_testimony) = match admit_selected_qualification(
        state,
        context,
        authority,
        closure_limits,
        selector,
        &relationship,
        witness,
        project_context_resolver,
    )? {
        Some((admitted, retained)) => (Some(admitted), retained),
        None => (None, None),
    };
    super::product_qualification::with_state_guard(authority, |guard| {
        ryeos_state::external_content::products::publication::verify_product_manifest_against_bounds(
            authority,
            evidence,
            &relationship.required_product.bounds,
            closure_limits,
            guard,
        )
    })?;
    let selection = ResolvedExternalProductSelection {
        schema: ryeos_state::external_content::products::composition::RESOLVED_EXTERNAL_PRODUCT_SELECTION_SCHEMA.to_owned(),
        declaration_id: slot.id.clone(),
        relationship_name: slot.relationship.clone(),
        relationship_ref: slot.relationship_ref.clone(),
        relationship_raw_content_digest: relationship_resolution.root.raw_content_digest.clone(),
        relationship_project_dependent: crate::external_content_admission::resolution_has_project_contributor(&relationship_resolution),
        relationship,
        witness_hash: selector.witness_hash.clone(),
        witness_source: selector.witness_source.clone(),
        witness_coordinate: ProductCaptureCoordinate::from_evidence(evidence)?,
        qualification,
        producer: evidence.root_producer.clone(),
        owner_principal: evidence.owner_principal.clone(),
        consumer_source,
        pre_selection_effective_definition_digest: base_digest,
        manifest_hash: evidence.manifest_hash.clone(),
        manifest_kind: evidence.manifest_kind.clone(),
        declaration: ResolvedProductDeclaration {
            id: slot.id.clone(), kind: slot.kind, manifest_hash: evidence.manifest_hash.clone(),
            mount_root: slot.mount_root, mount: slot.mount.clone(),
        },
        remote_testimony,
    };
    selection.validate()?;
    Ok(selection)
}

/// An admitted qualification and, when it is a remote testimony accepted
/// under local policy, the retained acceptance that lets recovery
/// re-authenticate it without current grants.
type AdmittedSelectionQualification = (
    ryeos_state::external_content::products::composition::AdmittedProductQualification,
    Option<ryeos_state::objects::RetainedRemoteQualificationTestimony>,
);

fn admit_selected_qualification(
    state: &AppState,
    context: &HandlerContext,
    authority: &ryeos_state::PinnedStateAuthority,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    selector: &ProductSelection,
    relationship: &ryeos_state::external_content::products::composition::ProductRelationship,
    product: &ryeos_state::external_content::products::publication::VerifiedProductWitness,
    project_context_resolver: Option<
        &dyn super::product_qualification::QualificationProjectContextResolver,
    >,
) -> anyhow::Result<Option<AdmittedSelectionQualification>> {
    use super::product_qualification as qualification;
    use ryeos_state::external_content::products::composition::AdmittedProductQualification;
    let (policy_ref, hash) = match (
        &relationship.qualification.policy_ref,
        &selector.qualification_hash,
    ) {
        (None, None) => return Ok(None),
        (Some(policy), Some(hash)) => (policy, hash),
        _ => bail!("product selection must provide exactly its declared qualification proof"),
    };
    if selector.remote_testimony.is_some() {
        // The proof is another node's testimony, admitted under local policy.
        // It is never loaded as, or re-derived into, a local qualification.
        let (admitted, retained) =
            super::qualification_testimony::verify_current_remote_selection_testimony(
                state,
                context,
                authority,
                limits,
                selector,
                relationship,
                product,
            )?;
        return Ok(Some((admitted, Some(retained))));
    }
    let proof = qualification::with_state_guard(authority, |guard| {
        qualification::load_current_qualification(
            state,
            authority,
            guard,
            limits,
            &context.fingerprint,
            hash,
        )
    })?;
    qualification::verify_loaded_qualification_against_relationship(
        state,
        context,
        authority,
        limits,
        policy_ref,
        relationship,
        &proof,
        product,
        false,
        project_context_resolver,
    )?;
    Ok(Some((
        AdmittedProductQualification {
            attestation_hash: proof.attestation_hash,
            evidence: proof.evidence,
        },
        None,
    )))
}

/// A recovered capsule has already admitted source, relationship and testimony.
/// Validate those retained facts against the sealed selector; do not replace
/// them with today's source, a newer witness head, or a mutable project path.
pub fn verify_recovered_selections(
    state: &AppState,
    resolution: &ResolutionOutput,
    subject: &SubjectResolutionAuthority,
    owner_principal: &str,
    selectors: &[ProductSelection],
) -> anyhow::Result<()> {
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    verify_recovered_selections_guarded(
        state,
        &authority,
        &guard,
        limits,
        resolution,
        subject,
        owner_principal,
        selectors,
    )
}

pub(super) fn verify_recovered_selections_guarded(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    limits: ryeos_state::object_closure::ObjectClosureLimits,
    resolution: &ResolutionOutput,
    subject: &SubjectResolutionAuthority,
    owner_principal: &str,
    selectors: &[ProductSelection],
) -> anyhow::Result<()> {
    authority.ensure_guard(guard)?;
    validate_selection_batch(selectors)?;
    let source = product_consumer_source(resolution, subject)?;
    let selections = resolved_external_product_selections(resolution)?
        .context("recovered product consumer lost its admitted selections")?;
    if selections.len() != selectors.len() {
        bail!("recovered product consumer has a different selection count");
    }
    for selector in selectors {
        let selection = selections
            .get(&selector.declaration_id)
            .context("recovered product consumer lost the sealed selection")?;
        selection.validate()?;
        match (&selection.qualification, &selection.remote_testimony) {
            (Some(proof), Some(retained)) => {
                // A remote testimony is authenticated through its retained
                // acceptance alone: no current grant, policy or clock is
                // reapplied, and the origin's verifier realization is not in
                // this node's CAS. The consumer content it names must still
                // be fully present here.
                super::qualification_testimony::verify_retained_remote_testimony_guarded(
                    state,
                    authority,
                    guard,
                    limits,
                    retained,
                    proof,
                    owner_principal,
                )?;
                let content =
                    proof.evidence.consumer_content.as_ref().context(
                        "recovered remote product testimony carries no consumer content",
                    )?;
                super::product_qualification::require_retained_consumer_content_closure(
                    authority, guard, limits, content,
                )?;
                if retained.acceptance.product_source.as_ref() != Some(&selection.witness_source) {
                    bail!("recovered remote testimony was accepted for a different product source");
                }
            }
            (Some(proof), None) => {
                super::product_qualification::verify_retained_qualification_guarded(
                    state,
                    authority,
                    guard,
                    limits,
                    proof,
                    owner_principal,
                )?;
            }
            (None, _) => {}
        }
        if selection.witness_hash != selector.witness_hash
            || selection.witness_source != selector.witness_source
            || selection
                .qualification
                .as_ref()
                .map(|proof| &proof.attestation_hash)
                != selector.qualification_hash.as_ref()
            || selection.remote_testimony.as_ref().map(|retained| {
                (
                    &retained.acceptance_hash,
                    &retained.acceptance.acceptance_policy_ref,
                )
            }) != selector
                .remote_testimony
                .as_ref()
                .map(|remote| (&remote.acceptance_hash, &remote.acceptance_policy_ref))
            || selection.owner_principal != owner_principal
            || selection.consumer_source != source
        {
            bail!("recovered product selection contradicts sealed invocation authority");
        }
        let witness = super::product_receipt::load_product_source(
            state,
            authority,
            guard,
            limits,
            owner_principal,
            &selection.witness_hash,
            &selection.witness_source,
            super::product_receipt::ProductSourceVerification::Retained,
        )?;
        verify_witness_projection(selection, &witness)?;
    }
    Ok(())
}

fn product_consumer_source(
    resolution: &ResolutionOutput,
    subject: &SubjectResolutionAuthority,
) -> anyhow::Result<ResolvedProductConsumerSource> {
    if !matches!(
        resolution.effective_trust_class,
        ryeos_engine::resolution::TrustClass::TrustedProject
            | ryeos_engine::resolution::TrustClass::TrustedBundle
    ) {
        bail!("product consumption requires an admitted signed consumer");
    }
    // Selection testimony names the owner of the declaration-bearing
    // executable, not the project context used to resolve its relationship
    // Configs. A bundled verifier may require a pinned project for those
    // Configs while retaining its bundle provenance in every selected product
    // record. The binding authority separately carries that pinned context.
    if matches!(
        declaring_authority(resolution)?,
        ryeos_engine::external_content::DeclaringAuthority::Bundle(_)
    ) {
        let publisher_fingerprint = resolution
            .root
            .signer_fingerprint
            .clone()
            .context("bundle product consumer has no verified publisher fingerprint")?;
        return Ok(ResolvedProductConsumerSource::InstalledBundle {
            consumer_ref: resolution.root.resolved_ref.clone(),
            publisher_fingerprint,
        });
    }
    // The existing owner supplies exact source closure and source provenance.
    // Strip its effective digest: source testimony cannot embed the D1 which
    // this selection itself will compute.
    use ryeos_state::objects::ExternalContentConsumerAuthority;
    let mut before_realization = resolution.clone();
    before_realization
        .composed
        .derived
        .remove(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY);
    // A product-slot consumer is generation-scoped: its selections become part
    // of its identity.
    Ok(
        match crate::external_content_admission::generation_scoped_consumer_authority(
            &before_realization,
            subject,
        )? {
            ExternalContentConsumerAuthority::InstalledBundle {
                consumer_ref,
                publisher_fingerprint,
            } => ResolvedProductConsumerSource::InstalledBundle {
                consumer_ref,
                publisher_fingerprint,
            },
            ExternalContentConsumerAuthority::PinnedProject {
                consumer_ref,
                publisher_fingerprint,
                project_snapshot_hash,
                source_closure,
                ..
            } => ResolvedProductConsumerSource::PinnedProject {
                consumer_ref,
                publisher_fingerprint,
                project_snapshot_hash,
                source_closure,
            },
            ExternalContentConsumerAuthority::ProjectProduct { .. } => {
                bail!("a product-slot consumer has no project-product authority")
            }
        },
    )
}

pub(crate) fn verify_witness_projection(
    selection: &ResolvedExternalProductSelection,
    witness: &ryeos_state::external_content::products::publication::VerifiedProductWitness,
) -> anyhow::Result<()> {
    let evidence = &witness.evidence;
    if selection.witness_hash != witness.attestation_hash
        || selection.witness_coordinate != ProductCaptureCoordinate::from_evidence(evidence)?
        || selection.owner_principal != evidence.owner_principal
        || selection.producer != evidence.root_producer
        || selection.manifest_hash != evidence.manifest_hash
        || selection.manifest_kind != evidence.manifest_kind
    {
        bail!("retained product witness contradicts the admitted selection testimony");
    }
    selection
        .relationship
        .validate_compatible_product_evidence(evidence)?;
    Ok(())
}

type ManifestGroups = BTreeMap<(String, String), (Vec<String>, u64)>;

fn manifest_groups(
    witnesses: &BTreeMap<
        String,
        ryeos_state::external_content::products::publication::VerifiedProductWitness,
    >,
    maximum_bytes: u64,
) -> anyhow::Result<ManifestGroups> {
    collect_manifest_groups(
        witnesses.iter().map(|(declaration, witness)| {
            let evidence = &witness.evidence;
            (
                declaration.clone(),
                evidence.manifest_kind.clone(),
                evidence.manifest_hash.clone(),
                evidence.total_bytes,
            )
        }),
        maximum_bytes,
    )
}

fn collect_manifest_groups(
    manifests: impl IntoIterator<Item = (String, String, String, u64)>,
    maximum_bytes: u64,
) -> anyhow::Result<ManifestGroups> {
    let mut groups: ManifestGroups = BTreeMap::new();
    for (declaration_id, kind, hash, total_bytes) in manifests {
        let group = groups
            .entry((kind, hash))
            .or_insert_with(|| (Vec::new(), total_bytes));
        if group.1 != total_bytes {
            bail!("same product manifest has contradictory byte accounting");
        }
        group.0.push(declaration_id);
    }
    let total = groups.values().try_fold(0_u64, |sum, (_, bytes)| {
        sum.checked_add(*bytes)
            .context("product batch byte accounting overflow")
    })?;
    if total > maximum_bytes {
        bail!("product batch exceeds its aggregate import ceiling: {total} > {maximum_bytes}");
    }
    Ok(groups)
}

/// Finish the normal fresh import/bind transaction after exact source selection.
/// The caller keeps its prepared pinned project/source publication alive until
/// this operation returns. This does not accept unverified caller projections.
pub async fn compose_selected_products(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ComposeRetainedProductsRequest,
    resolution: &ResolutionOutput,
    prepared: PreparedProductImports,
) -> anyhow::Result<ComposeRetainedProductsResponse> {
    request.validate()?;
    crate::operator_authority::require_admitted_operator(&state, &context)?;
    if prepared.request_digest
        != lillux::sha256_hex(lillux::canonical_json(&serde_json::to_value(&request)?)?.as_bytes())
    {
        bail!("product composition changed after its exact batch was prepared");
    }
    let subject = request.subject_resolution_authority();
    verify_recovered_selections(
        &state,
        resolution,
        &subject,
        &context.fingerprint,
        &request.selections,
    )?;
    let selected_digest =
        ryeos_engine::external_content::pre_external_realization_consumer_digest(resolution)?;
    let selected = resolved_external_product_selections(resolution)?
        .context("composed product selection disappeared")?;
    if selected != prepared.selections || resolution.root.resolved_ref != request.consumer_ref {
        bail!("product batch lost its exact prepared consumer selection");
    }
    let selection_identity_digests = selection_identity_digests(&selected)?;
    // The composed resolution carries its selections, so it is
    // generation-scoped.
    let consumer = crate::external_content_admission::generation_scoped_consumer_authority(
        resolution, &subject,
    )?;
    let mut bindings = Vec::with_capacity(prepared.imports.len());
    for (declaration_ids, imported) in prepared.imports {
        let manifest_kind = imported.manifest_kind.clone();
        let manifest_hash = imported.manifest_hash.clone();
        let total_bytes = imported.total_bytes;
        let binding = super::bind_selected_product_resolution(
            Arc::clone(&state),
            context.clone(),
            resolution,
            &subject,
            imported,
        )
        .await?;
        bindings.push(ProductCompositionBinding {
            declaration_ids,
            manifest_kind,
            manifest_hash,
            total_bytes,
            binding,
        });
    }
    Ok(ComposeRetainedProductsResponse {
        consumer,
        project_context: request.project_context,
        pre_selection_effective_definition_digest: prepared.d0,
        selected_effective_definition_digest: selected_digest,
        selections: request.selections,
        selection_identity_digests,
        bindings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn selection_identity_map_preserves_distinct_slots_sharing_one_manifest() {
        let requirement =
            ryeos_state::external_execution::admission::test_support::fixture_requirement();
        let qualification_use =
            ryeos_state::external_execution::admission::test_support::fixture_qualification_use(
                &requirement,
            )
            .unwrap();
        let selections = ryeos_state::external_execution::admission::test_support::qualified_external_candidate_selections(
            &"7".repeat(64),
            &requirement,
            &qualification_use,
        ).unwrap();
        let first = selections.get("auxiliary").unwrap();
        let mut second = first.clone();
        second.declaration_id = "second".into();
        second.declaration.id = "second".into();
        second.declaration.mount = "qualification/second".into();
        second.relationship.consumer.declaration_id = "second".into();
        second.relationship.name = "second_to_consumer".into();
        second.relationship_name = second.relationship.name.clone();
        let both = ResolvedExternalProductSelections::new(BTreeMap::from([
            (first.declaration_id.clone(), first.clone()),
            (second.declaration_id.clone(), second),
        ]))
        .unwrap();
        let measured = selection_identity_digests(&both).unwrap();
        assert_eq!(measured.len(), 2);
        assert_eq!(
            both.get("auxiliary").unwrap().manifest_hash,
            both.get("second").unwrap().manifest_hash
        );
        for (id, selection) in both.iter() {
            assert_eq!(measured[id], selection.semantic_identity_digest().unwrap());
        }
        assert_ne!(measured["auxiliary"], measured["second"]);
    }

    fn request() -> ComposeRetainedProductsRequest {
        ComposeRetainedProductsRequest {
            consumer_ref: "config:example/environment".to_owned(),
            project_context: Some(ProductCompositionProjectContext {
                snapshot_hash: "b".repeat(64),
            }),
            selections: vec![ProductSelection {
                declaration_id: "runtime".to_owned(),
                witness_hash: "a".repeat(64),
                witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                qualification_hash: None,
                remote_testimony: None,
            }],
            maximum_bytes: 1024,
        }
    }

    #[test]
    fn composition_request_is_exact_and_does_not_carry_derived_authority() {
        let request = request();
        request.validate().unwrap();
        assert!(matches!(
            request.subject_resolution_authority(),
            SubjectResolutionAuthority::PinnedGeneration { ref snapshot_hash }
                if snapshot_hash == &"b".repeat(64)
        ));
        assert_eq!(
            serde_json::to_value(&request.selections).unwrap(),
            json!([{
                "declaration_id": "runtime", "witness_hash": "a".repeat(64),
                "witness_source": {"kind":"local_capture"},
                "qualification_hash": null, "remote_testimony": null,
            }])
        );
        for field in [
            "relationship_name",
            "manifest_hash",
            "producer",
            "binding_hash",
            "consumer_project_path",
        ] {
            let mut value = serde_json::to_value(&request).unwrap();
            value[field] = json!("caller assertion");
            assert!(serde_json::from_value::<ComposeRetainedProductsRequest>(value).is_err());
        }
        let mut value = serde_json::to_value(&request).unwrap();
        value.as_object_mut().unwrap().remove("project_context");
        assert!(serde_json::from_value::<ComposeRetainedProductsRequest>(value).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value["project_context"] = json!(null);
        let projectless: ComposeRetainedProductsRequest = serde_json::from_value(value).unwrap();
        projectless.validate().unwrap();
        assert_eq!(
            projectless.subject_resolution_authority(),
            SubjectResolutionAuthority::Projectless
        );
        let mut value = serde_json::to_value(&request).unwrap();
        value["selections"][0]
            .as_object_mut()
            .unwrap()
            .remove("qualification_hash");
        assert!(serde_json::from_value::<ComposeRetainedProductsRequest>(value).is_err());
    }

    #[test]
    fn composition_refuses_unpinned_or_unsupported_consumer_coordinates() {
        for consumer in [
            "worker:example/consumer@latest",
            "config:example/environment@latest",
            "environment",
        ] {
            let mut request = request();
            request.consumer_ref = consumer.to_owned();
            assert!(request.validate().is_err());
        }
        let mut request = request();
        request.project_context.as_mut().unwrap().snapshot_hash = "B".repeat(64);
        assert!(request.validate().is_err());
        request.project_context.as_mut().unwrap().snapshot_hash = "b".repeat(64);
        request.maximum_bytes = 0;
        assert!(request.validate().is_err());
    }

    #[test]
    fn composition_request_defers_kind_eligibility_to_signed_content_contract() {
        for kind in [
            "tool",
            "graph",
            "config",
            "worker",
            "directive",
            "custom_consumer",
        ] {
            let mut request = request();
            request.consumer_ref = format!("{kind}:example/consumer");
            request.project_context = None;
            request.validate().unwrap();
            assert_eq!(
                request.subject_resolution_authority(),
                SubjectResolutionAuthority::Projectless
            );
        }
    }

    #[test]
    fn relationship_lookup_preserves_admitted_cow_operational_generation_and_root() {
        use ryeos_engine::item_resolution::ResolutionRoots;
        let root = std::path::PathBuf::from("/admitted/exact-source-generation");
        let roots = ResolutionRoots::from_registered(
            Some(root.clone()),
            &[],
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
            ),
        );
        let base = "a".repeat(64);
        for generation in ["b".repeat(64), "c".repeat(64)] {
            let subject = SubjectResolutionAuthority::CowWorkspace {
                base_snapshot_hash: base.clone(),
                current_operational_generation: generation.clone(),
            };
            let request =
                relationship_resolution_request(&roots, &subject, "config:example/relationships")
                    .unwrap();
            assert_eq!(request.project_root, Some(root.clone()));
            assert_eq!(request.subject_resolution_authority, subject);
            assert_eq!(
                request
                    .subject_resolution_authority
                    .operational_generation(),
                Some(generation.as_str())
            );
            assert_eq!(request.item_ref.to_string(), "config:example/relationships");
            assert_eq!(request.expected_kind.as_deref(), Some("config"));
            let pinned = SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: generation,
            };
            let pinned_request =
                relationship_resolution_request(&roots, &pinned, "config:example/relationships")
                    .unwrap();
            assert_eq!(pinned_request.project_root, request.project_root);
            assert_eq!(pinned_request.subject_resolution_authority, pinned);
        }
    }

    #[test]
    fn relationship_lookup_states_the_roots_logical_project_not_the_checkout() {
        use ryeos_engine::item_resolution::ResolutionRoots;
        let checkout = std::path::PathBuf::from("/admitted/exact-source-generation");
        let logical: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "a".repeat(64)).parse().unwrap();
        let pinned = SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "a".repeat(64),
        };
        let stated = ResolutionRoots::from_registered(
            Some(checkout.clone()),
            &[],
            ryeos_engine::contracts::LogicalProject::Stated(logical.clone()),
        );
        let request =
            relationship_resolution_request(&stated, &pinned, "config:example/relationships")
                .unwrap();
        assert_eq!(
            request.logical_project,
            ryeos_engine::contracts::LogicalProject::Stated(logical)
        );
        assert_eq!(request.project_root, Some(checkout.clone()));

        let unstated = ResolutionRoots::from_registered(
            Some(checkout.clone()),
            &[],
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
            ),
        );
        let request =
            relationship_resolution_request(&unstated, &pinned, "config:example/relationships")
                .unwrap();
        assert_eq!(
            request.logical_project,
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotStated
            )
        );
        assert_eq!(request.project_root, Some(checkout));
    }

    #[test]
    fn relationship_lookup_never_promotes_live_or_loose_roots() {
        use ryeos_engine::item_resolution::ResolutionRoots;
        let roots = ResolutionRoots::from_registered(
            None,
            &[],
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
        );
        let projectless = relationship_resolution_request(
            &roots,
            &SubjectResolutionAuthority::Projectless,
            "config:example/relationships",
        )
        .unwrap();
        assert_eq!(projectless.project_root, None);
        assert_eq!(
            projectless.subject_resolution_authority,
            SubjectResolutionAuthority::Projectless
        );
        let cow = SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: "a".repeat(64),
            current_operational_generation: "b".repeat(64),
        };
        assert!(
            relationship_resolution_request(&roots, &cow, "config:example/relationships").is_err()
        );
        let loose = ResolutionRoots::from_flat(
            Some("/loose/project/.ryeos".into()),
            vec![],
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
            ),
        );
        assert!(
            relationship_resolution_request(&loose, &cow, "config:example/relationships").is_err()
        );
        let registered = ResolutionRoots::from_registered(
            Some("/admitted/source".into()),
            &[],
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
            ),
        );
        assert!(
            relationship_resolution_request(
                &registered,
                &SubjectResolutionAuthority::LiveFs,
                "config:example/relationships"
            )
            .is_err()
        );
    }

    #[test]
    fn bundle_product_selection_provenance_remains_bundle_owned_under_pinned_context() {
        use ryeos_engine::contracts::ItemSourceRoot;
        use ryeos_engine::resolution::{
            KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor, TrustClass,
        };

        let resolution = ResolutionOutput {
            root: ResolvedAncestor {
                requested_id: "qualification/verify".into(),
                resolved_ref: "tool:qualification/verify".into(),
                source_path:
                    "/bundles/environment-qualification/.ryeos/tools/qualification/verify.py".into(),
                source_space: ItemSpace::Bundle,
                source_root: ItemSourceRoot::Bundle {
                    name: "knowledge".into(),
                },
                trust_class: TrustClass::TrustedBundle,
                signer_fingerprint: Some("a".repeat(64)),
                alias_resolution: None,
                added_by: ResolutionStepName::PipelineInit,
                raw_content: String::new(),
                source_content_digest: "b".repeat(64),
                raw_content_digest: "c".repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: Default::default(),
            effective_trust_class: TrustClass::TrustedBundle,
            composed: KindComposedView::identity(serde_json::json!({
                "executor_id": "@subprocess",
                "config": {"command": "verification"}
            })),
        };
        let source = product_consumer_source(
            &resolution,
            &SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: "d".repeat(64),
            },
        )
        .unwrap();
        assert!(matches!(
            source,
            ResolvedProductConsumerSource::InstalledBundle { .. }
        ));
    }

    #[test]
    fn composition_requires_a_bounded_canonical_complete_selection_request() {
        let mut request = request();
        request.selections.push(request.selections[0].clone());
        assert!(request.validate().is_err());
        request.selections[1].declaration_id = "aaa".to_owned();
        assert!(request.validate().is_err());
        request
            .selections
            .sort_by(|left, right| left.declaration_id.cmp(&right.declaration_id));
        request.validate().unwrap();
        request.selections.clear();
        assert!(request.validate().is_err());
    }

    #[test]
    fn manifest_batch_bound_is_aggregate_but_shared_bytes_are_counted_once() {
        let entry = |id: &str, hash: &str, size: u64| {
            (id.to_owned(), "tree".to_owned(), hash.to_owned(), size)
        };
        let groups = collect_manifest_groups(
            [
                entry("a", "one", 6),
                entry("b", "one", 6),
                entry("c", "two", 4),
            ],
            10,
        )
        .unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[&("tree".to_owned(), "one".to_owned())].0, ["a", "b"]);
        assert!(collect_manifest_groups([entry("a", "one", 6), entry("b", "two", 6)], 10).is_err());
        assert!(collect_manifest_groups([entry("a", "one", 6), entry("b", "one", 7)], 20).is_err());
        assert!(
            collect_manifest_groups(
                [entry("a", "one", u64::MAX), entry("b", "two", 1)],
                u64::MAX
            )
            .is_err()
        );
    }

    /// The fact recorded on a selection is the shared predicate applied to the
    /// relationship's real resolution, the same call `select_verified_product`
    /// makes. A bundle-owned relationship records false; the same ref overlaid
    /// from project space records true (the root-space arm). The config kind
    /// has no extends chain or references, so the ancestor and referenced-item
    /// arms are covered by the predicate's own unit test.
    #[test]
    fn relationship_resolution_records_project_dependence_from_its_real_source() {
        use lillux::crypto::SigningKey;
        use ryeos_engine::trust::TrustedSigner;

        const REF: &str = "config:product-fixture/relationships";
        let sign = |path: &std::path::Path, source: &str, key: &SigningKey| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                path,
                lillux::signature::sign_content(source, key, "#", None),
            )
            .unwrap();
        };
        let directory = tempfile::tempdir().unwrap();
        let (_store_owner, mut state) =
            crate::state::test_support::build(directory.path()).unwrap();
        let signer = SigningKey::from_bytes(&[53; 32]);
        let relationship_source = |marker: &str| {
            format!(
                "category: product-fixture\nname: relationships\nversion: '1.0.0'\nmarker: {marker}\n"
            )
        };
        let bundle = directory.path().join("fixture-bundle");
        sign(
            &bundle.join(".ryeos/manifest.yaml"),
            "name: product-bundle\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
            &signer,
        );
        sign(
            &bundle.join(".ryeos/config/product-fixture/relationships.yaml"),
            &relationship_source("bundle"),
            &signer,
        );
        let project = directory.path().join("project");
        std::fs::create_dir_all(&project).unwrap();

        let core = ryeos_engine::test_support::core_bundle_root();
        let roots = vec![core.clone(), bundle];
        let trust = crate::state::test_support::live_trust_store_with(vec![TrustedSigner {
            fingerprint: lillux::signature::compute_fingerprint(&signer.verifying_key()),
            verifying_key: signer.verifying_key(),
            label: Some("product fixture".into()),
        }]);
        let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(
            &[core.join(".ryeos/node/engine/kinds")],
            &trust,
        )
        .unwrap();
        let (parsers, _) =
            ryeos_engine::parsers::ParserRegistry::load_base(&roots, &trust, &kinds).unwrap();
        let handlers = ryeos_engine::test_support::load_live_handler_registry();
        let composers =
            ryeos_engine::composers::ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
        let tagged = roots
            .iter()
            .map(|root| {
                (
                    root.clone(),
                    ryeos_engine::resolution::TrustClass::TrustedBundle,
                )
            })
            .collect::<Vec<_>>();
        let protocols =
            ryeos_engine::protocols::ProtocolRegistry::load_base(&tagged, &trust).unwrap();
        let validators =
            ryeos_engine::effective_validators::EffectiveValidatorRegistry::from_kinds(
                &kinds,
                &handlers,
                state.isolation.clone(),
                &roots,
            )
            .unwrap();
        // The installed bundle's name must differ from the relationship's
        // namespace: a project may not shadow a namespace named for a bundle.
        let registered = ["core", "product-bundle"]
            .into_iter()
            .zip(roots.iter())
            .map(
                |(name, root)| ryeos_engine::item_resolution::RegisteredBundleRoot {
                    owned_namespaces: Vec::new(),
                    name: name.into(),
                    canonical_root: root.clone(),
                },
            )
            .collect();
        state.engine = Arc::new(
            ryeos_engine::engine::Engine::new(
                kinds,
                ryeos_engine::parsers::ParserDispatcher::new(parsers, handlers),
                roots,
            )
            .with_trust_store(trust.clone())
            .with_node_trust_store(trust)
            .with_composers(composers)
            .with_protocols(protocols)
            .with_effective_validators(validators)
            .with_registered_bundle_roots(registered),
        );

        let subject = SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "d".repeat(64),
        };
        let recorded = |engine: &ryeos_engine::engine::Engine| {
            let roots = engine.resolution_roots(
                Some(project.clone()),
                ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
                ),
            );
            let resolution = engine
                .effective_resolution_output(
                    relationship_resolution_request(&roots, &subject, REF).unwrap(),
                )
                .unwrap();
            (
                resolution.root.source_space,
                crate::external_content_admission::resolution_has_project_contributor(&resolution),
            )
        };

        assert_eq!(recorded(&state.engine), (ItemSpace::Bundle, false));

        sign(
            &project.join(".ryeos/config/product-fixture/relationships.yaml"),
            &relationship_source("project"),
            &signer,
        );
        assert_eq!(recorded(&state.engine), (ItemSpace::Project, true));
    }
}

#[cfg(test)]
mod standing_tests {
    use super::*;
    use ryeos_engine::external_content::{ExternalContentKind, ExternalContentMountRoot};
    use ryeos_engine::launch::plan_builder::ChainSlotDeclarer;
    use serde_json::json;

    const FUNCTION: &str = "tool:ryeos/core/runtimes/python/function";
    const SCRIPT: &str = "tool:ryeos/core/runtimes/python/script";

    fn entry_value(runtime: &str, slot: &str) -> serde_json::Value {
        json!({
            "runtime_item_ref": runtime,
            "slot_id": slot,
            "attester": {"principal": "fp:attester", "origin_site_id": "site:origin"},
            "attester_verifying_key": vec![7u8; 32],
            "origin_node_verifying_key": vec![9u8; 32],
            "product": {
                "witness_hash": "b".repeat(64),
                "qualification_hash": "c".repeat(64),
                "relationship": "runtime_to_qualified_runtime",
            },
            "acceptance_policy_ref": "config:ryeos/core/acceptance/python",
            "acceptance_policy_digest": "d".repeat(64),
            "qualification_policy_ref": "config:ryeos/core/qualification/python",
            "qualification_policy_digest": "e".repeat(64),
        })
    }

    fn policy(entries: Vec<serde_json::Value>, host: &[(&str, &str)]) -> RuntimeProductsPolicy {
        serde_json::from_value(json!({
            "schema": 1,
            "entries": entries,
            "host_interpreters": host
                .iter()
                .map(|(runtime, slot)| json!({"runtime_item_ref": runtime, "slot_id": slot}))
                .collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    fn slot(runtime: &str, id: &str) -> StandingRuntimeSlot {
        StandingRuntimeSlot {
            runtime_ref: runtime.to_owned(),
            slot_id: id.to_owned(),
            kind: ExternalContentKind::Tree,
            mount_root: ExternalContentMountRoot::ExecutionRuntime,
            mount: id.to_owned(),
        }
    }

    const GENERATION: &str = "9999999999999999999999999999999999999999999999999999999999999999";

    fn accepted() -> ProfileRuntimeAcceptance {
        ProfileRuntimeAcceptance {
            acceptance_hash: "1".repeat(64),
            product_witness_hash: "2".repeat(64),
            qualification_hash: "3".repeat(64),
            manifest_hash: "4".repeat(64),
            coordinate_id: "coordinate".to_owned(),
        }
    }

    fn code(error: &anyhow::Error) -> &'static str {
        StandingRealizationRefused::find(error)
            .unwrap_or_else(|| panic!("not a typed standing refusal: {error:#}"))
            .code()
    }

    #[test]
    fn a_chain_with_no_slot_has_no_record_and_never_asks_the_verifier() {
        let policy = policy(vec![], &[]);
        let decided = decide_standing_runtime_products(&[], &policy, GENERATION, &mut |_, _| {
            panic!("no slot, no verification")
        })
        .unwrap();
        assert!(decided.is_none());
    }

    #[test]
    fn an_unstated_slot_refuses_typed_and_names_the_runtime_and_slot() {
        let policy = policy(vec![], &[(SCRIPT, "python")]);
        let error = decide_standing_runtime_products(
            &[slot(SCRIPT, "python"), slot(FUNCTION, "python")],
            &policy,
            GENERATION,
            &mut |_, _| panic!("a host line and an unstated slot verify nothing"),
        )
        .unwrap_err();
        assert_eq!(code(&error), RUNTIME_SLOT_SOURCE_UNSTATED);
        let text = error.to_string();
        assert!(text.contains(FUNCTION) && text.contains("python"), "{text}");
    }

    #[test]
    fn a_slot_declared_twice_in_one_chain_refuses_typed() {
        let policy = policy(vec![], &[(SCRIPT, "python")]);
        let error = decide_standing_runtime_products(
            &[slot(SCRIPT, "python"), slot(SCRIPT, "python")],
            &policy,
            GENERATION,
            &mut |_, _| panic!("a host line verifies nothing"),
        )
        .unwrap_err();
        assert_eq!(code(&error), STANDING_RUNTIME_SLOT_DUPLICATED);
    }

    #[test]
    fn a_host_line_records_host_and_an_entry_records_the_verified_pin() {
        let entry = entry_value(FUNCTION, "python");
        let policy = policy(vec![entry.clone()], &[(SCRIPT, "python")]);
        let mut verified = Vec::new();
        let record = decide_standing_runtime_products(
            &[slot(FUNCTION, "python"), slot(SCRIPT, "python")],
            &policy,
            GENERATION,
            &mut |slot, entry| {
                verified.push((slot.runtime_ref.clone(), entry.slot_id.clone()));
                Ok(accepted())
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(verified, [(FUNCTION.to_owned(), "python".to_owned())]);
        assert_eq!(
            record.get(SCRIPT, "python").unwrap().source,
            StandingRuntimeSource::Host
        );
        let expected_entry_digest = ryeos_state::objects::canonical_value_digest(
            &serde_json::to_value(policy.entry_for(FUNCTION, "python").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            record.get(FUNCTION, "python").unwrap().source,
            StandingRuntimeSource::Pinned {
                acceptance_hash: "1".repeat(64),
                manifest_hash: "4".repeat(64),
                qualification_hash: "3".repeat(64),
                product_witness_hash: "2".repeat(64),
                entry_digest: expected_entry_digest,
                generation_digest: GENERATION.to_owned(),
                kind: ExternalContentKind::Tree,
                mount_root: ExternalContentMountRoot::ExecutionRuntime,
                mount: "python".to_owned(),
            }
        );
    }

    #[test]
    fn a_failed_verification_propagates_typed_and_never_falls_to_host() {
        let policy = policy(vec![entry_value(FUNCTION, "python")], &[]);
        let error = decide_standing_runtime_products(
            &[slot(FUNCTION, "python")],
            &policy,
            GENERATION,
            &mut |_, _| {
                Err(
                    super::super::qualification_testimony::profile_acceptance_refused(
                        super::super::qualification_testimony::RUNTIME_PRODUCT_ACCEPTANCE_MISSING,
                        "no acceptance",
                    ),
                )
            },
        )
        .unwrap_err();
        let refused = super::super::qualification_testimony::ProfileAcceptanceRefused::find(&error)
            .expect("the verifier's typed refusal survives");
        assert_eq!(refused.code(), "runtime_product_acceptance_missing");
    }

    fn some_record(host: bool) -> StandingRuntimeRealizations {
        let policy = if host {
            policy(vec![], &[(FUNCTION, "python")])
        } else {
            policy(vec![entry_value(FUNCTION, "python")], &[])
        };
        decide_standing_runtime_products(
            &[slot(FUNCTION, "python")],
            &policy,
            GENERATION,
            &mut |_, _| Ok(accepted()),
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn a_recovered_launch_refuses_every_difference_with_the_required_text() {
        let pinned = some_record(false);
        let host = some_record(true);
        const TEXT: &str =
            "standing realization mismatch for launch thread-9: end the launch and start it again";
        // Same, or absent on both sides, passes.
        require_standing_realizations_unchanged(
            "thread-9",
            Ok(Some(pinned.clone())),
            Some(&pinned),
        )
        .unwrap();
        require_standing_realizations_unchanged("thread-9", Ok(None), None).unwrap();
        // Changed, absent where one is produced, present where none is
        // produced, and an unreadable record all refuse.
        for (recorded, recomputed) in [
            (Ok(Some(host.clone())), Some(&pinned)),
            (Ok(None), Some(&pinned)),
            (Ok(Some(pinned.clone())), None),
            (Err(anyhow::anyhow!("not a record")), Some(&pinned)),
            (Err(anyhow::anyhow!("not a record")), None),
        ] {
            let error = require_standing_realizations_unchanged("thread-9", recorded, recomputed)
                .unwrap_err();
            assert_eq!(code(&error), STANDING_REALIZATION_MISMATCH);
            assert!(error.to_string().contains(TEXT), "{error}");
        }
    }

    fn declarer(
        source_root: ryeos_engine::contracts::ItemSourceRoot,
        source_space: ryeos_engine::contracts::ItemSpace,
        trust_class: ryeos_engine::resolution::TrustClass,
    ) -> ChainSlotDeclarer {
        ChainSlotDeclarer {
            chain_index: 1,
            resolved_ref: FUNCTION.to_owned(),
            kind: "tool".to_owned(),
            source_space,
            source_root,
            trust_class,
            authored: json!({"external_product_slots": [{
                "id": "python", "kind": "tree", "mount_root": "execution_runtime",
                "mount": "python", "relationship": "product",
                "relationship_ref": "config:test/relationship"
            }]}),
        }
    }

    #[test]
    fn only_a_trusted_bundle_runtime_contributes_slots() {
        use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
        use ryeos_engine::resolution::TrustClass;
        let contract = ryeos_engine::kind_registry::KindExternalContentDecl {
            realization_derived: ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY
                .to_owned(),
            allowed_roots: Vec::new(),
            allowed_mount_roots: vec![ExternalContentMountRoot::ExecutionRuntime],
            max_declarations: 4,
            large_content: None,
        };
        let bundle = ItemSourceRoot::Bundle {
            name: "core".to_owned(),
        };
        let slots = standing_slots_of_declarer(
            &declarer(bundle.clone(), ItemSpace::Bundle, TrustClass::TrustedBundle),
            Some(&contract),
        )
        .unwrap();
        assert_eq!(slots, [slot(FUNCTION, "python")]);
        assert!(
            standing_slots_of_declarer(
                &declarer(bundle, ItemSpace::Bundle, TrustClass::UntrustedProject),
                Some(&contract),
            )
            .is_err()
        );
        for (root, space) in [
            (ItemSourceRoot::Project, ItemSpace::Project),
            (ItemSourceRoot::Node, ItemSpace::Node),
        ] {
            let error = standing_slots_of_declarer(
                &declarer(root, space, TrustClass::TrustedBundle),
                Some(&contract),
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("only from a signed bundle"),
                "{error:#}"
            );
        }
    }
}
