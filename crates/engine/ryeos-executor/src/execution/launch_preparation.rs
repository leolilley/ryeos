//! Generic runtime launch-contract preparation.
//!
//! This module knows only signed declaration shapes, canonical refs, trust,
//! configuration snapshots, and bounded handler protocol values. Runtime-domain
//! key names and value schemas remain opaque.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{EffectivePrincipal, ItemSpace};
use ryeos_engine::error::EngineError;
use ryeos_engine::item_resolution::ResolutionRoots;
use ryeos_engine::parsers::ParserDispatcher;
use ryeos_engine::resolution::{ResolutionOutput, TrustClass};
use ryeos_engine::runtime_registry::{
    LaunchItemSpace, LaunchPreparationDecl, ProjectResultRequirement, RuntimeFactKind,
    VerifiedRuntime,
};
use ryeos_handler_protocol::{
    ItemSpaceWire, LaunchComposedViewWire, LaunchConfigContributorWire, LaunchConfigSnapshotWire,
    LaunchDiagnosticScalarWire, LaunchPrepareError, LaunchPrepareErrorClass, LaunchPrepareRequest,
    LaunchPrepareResponse, LaunchPreparedItemWire, LaunchSecretOriginWire, TrustClassWire,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dispatch_error::DispatchError;

const MAX_RUNTIME_DATA_VALUE_BYTES: usize = 1024 * 1024;
const MAX_RUNTIME_DATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_RUNTIME_FACT_BYTES: usize = 64 * 1024;
const MAX_SECRET_ORIGINS: usize = 64;
const MAX_SECRET_NAMES: usize = 32;
const MAX_JSON_DEPTH: usize = 32;
const MAX_HANDLER_ERROR_CODE_BYTES: usize = 64;
const MAX_HANDLER_ERROR_MESSAGE_BYTES: usize = 512;
const MAX_HANDLER_ERROR_DETAILS: usize = 32;
const MAX_HANDLER_ERROR_DETAIL_STRING_BYTES: usize = 256;
const MAX_HANDLER_ERROR_DETAILS_BYTES: usize = 8 * 1024;
const MAX_REF_BINDINGS: usize = 32;
const MAX_REF_BINDING_NAME_BYTES: usize = 64;
const MAX_REF_BINDING_VALUE_BYTES: usize = 2_048;
const MAX_EXECUTION_DEPENDENCY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONTENT_DEPENDENCY_BYTES: usize = 4 * 1024 * 1024;

const MAX_ENVIRONMENT_CONTRIBUTION_BYTES: usize = 256 * 1024;

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefBindingLaunchRecord {
    pub canonical_ref: String,
    pub source_space: ItemSpace,
    pub effective_trust_class: TrustClass,
    pub resolution: ryeos_engine::resolution::AsLaunchedResolutionDigest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedSecret {
    pub name: String,
    pub origin: LaunchSecretOriginWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedRuntimeLaunch {
    /// Restriction derived only from present, resolved signed ref bindings.
    /// It is not a claim that the invocation owns a suitable workspace.
    pub project_result_requirement: ProjectResultRequirement,
    /// Effective launch restrictions, sealed with this managed program.
    /// Fresh admission intersects signed subject projections with the parent;
    /// restart and cross-site rebinding preserve these exact values.
    pub filesystem_authority_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    pub network_authority_ceiling: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub target_requirement: Option<ryeos_engine::contracts::ExecutionTargetRequirement>,
    pub resource_authority_ceiling: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
    pub runtime_data: BTreeMap<String, Value>,
    pub required_secrets: Vec<PreparedSecret>,
    pub runtime_facts: BTreeMap<String, Value>,
    pub binding_records: BTreeMap<String, RefBindingLaunchRecord>,
    // This structure is authority for the managed runtime being launched now.
    // Its dependency names are not a namespace for programs a worker might
    // dispatch later. Those programs enter through ordinary child resolution
    // and admission, with their own effective program and capsule. Do not add
    // a deferred/delegated child context here merely to share toolchain bytes.
    /// Exact composed executable dependencies selected by the kind-owned
    /// preparer and resolved by the engine before the outer capsule is minted.
    /// Generic launch code treats names and payloads mechanically; consumers
    /// interpret only dependencies they own.
    pub execution_dependencies: BTreeMap<String, PreparedExecutionDependency>,
    /// Path-free retained bound items whose exact pinned external
    /// realizations contribute to named execution dependencies. Selection is
    /// kind-owned; generic launch code applies only the signed mechanical
    /// policy and never interprets workload configuration fields.
    pub content_dependencies: BTreeMap<String, PreparedContentDependency>,
    /// Invocation-selected bundle-event attachments after authorization and
    /// exact event/blob verification. These are dynamic siblings of static
    /// content dependencies and are sealed into the outer launch capsule.
    pub evidence_attachments: Vec<PreparedEvidenceAttachment>,
    /// Path-free, target-bound environment declarations selected by the
    /// preparer. They remain separate from content authority; content-backed
    /// values explicitly reference a prepared content dependency.
    pub environment_contributions: BTreeMap<String, PreparedEnvironmentContribution>,
    /// Session capsules admitted from execution dependencies before the outer
    /// launch capsule is minted. Keys remain preparer-owned opaque dependency
    /// names; generic launch code validates and retains only their hashes.
    pub admitted_sessions: BTreeMap<String, String>,
    /// Exact signed configuration contributors that influenced launch
    /// preparation. The prepared values remain sealed in `runtime_data`; this
    /// list exists so recovery can apply current signer revocation without
    /// reloading mutable config names.
    pub config_contributors: Vec<LaunchConfigContributorWire>,
    /// Validated financial authority sealed with this launch, exactly as
    /// declared by the runtime launch contract. `None` for runtimes whose
    /// contract declares no direct financial boundary.
    pub financial_authority: Option<PreparedFinancialAuthority>,
    /// Kind-owned external-effect authority emitted by launch preparation.
    /// Its family is opaque to generic launch code, which validates, seals,
    /// and transports the mechanical contract without interpreting it.
    pub external_effect_authority: Option<ryeos_effect_contract::AdmittedExternalEffectAuthority>,
}

fn project_result_requirement_for_bindings<'a>(
    declarations: &BTreeMap<String, ryeos_engine::runtime_registry::RefBindingDecl>,
    present: impl IntoIterator<Item = &'a String>,
) -> Result<ProjectResultRequirement, DispatchError> {
    let mut requirement = ProjectResultRequirement::None;
    let present: BTreeSet<_> = present.into_iter().collect();
    for name in &present {
        let declaration = declarations.get(*name).ok_or_else(|| {
            preparation_error(
                "undeclared_prepared_ref_binding",
                "prepared launch contains an undeclared ref binding",
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        if declaration.project_result_requirement == ProjectResultRequirement::RetainedGeneration {
            requirement = ProjectResultRequirement::RetainedGeneration;
        }
    }
    if declarations
        .iter()
        .any(|(name, decl)| decl.required && !present.contains(name))
    {
        return Err(preparation_error(
            "missing_prepared_ref_binding",
            "prepared launch omitted a required ref binding",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    Ok(requirement)
}

pub(crate) fn validate_prepared_project_result_requirement(
    runtime: &VerifiedRuntime,
    prepared: &PreparedRuntimeLaunch,
) -> Result<(), DispatchError> {
    let expected = project_result_requirement_for_bindings(
        &runtime.yaml.launch_contract.ref_bindings,
        prepared.binding_records.keys(),
    )?;
    if prepared.project_result_requirement != expected {
        return Err(preparation_error(
            "prepared_project_result_requirement_mismatch",
            "prepared project-result requirement contradicts its signed binding contract",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    Ok(())
}

fn project_result_requirement_satisfied_by_authority(
    requirement: ProjectResultRequirement,
    authority: &ryeos_state::objects::ExecutionProjectAuthority,
    borrowed: bool,
) -> bool {
    match requirement {
        ProjectResultRequirement::None => true,
        ProjectResultRequirement::RetainedGeneration => {
            !borrowed && authority.records_terminal_project_generation()
        }
    }
}

pub(crate) fn project_result_requirement_satisfied(
    prepared: &PreparedRuntimeLaunch,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
) -> bool {
    project_result_requirement_satisfied_by_authority(
        prepared.project_result_requirement,
        provenance.project_authority(),
        provenance.is_borrowed_child(),
    )
}

pub(crate) fn require_prepared_project_result(
    prepared: &PreparedRuntimeLaunch,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
) -> Result<(), DispatchError> {
    if !project_result_requirement_satisfied(prepared, provenance) {
        return Err(preparation_error(
            "launch_project_result_required",
            "a resolved binding requires an owned CoW execution retaining its terminal project generation; live, read-only, discard, and borrowed workspaces do not satisfy this requirement",
            LaunchPrepareErrorClass::Caller,
        ));
    }
    Ok(())
}

pub use ryeos_app::prepared_evidence_attachment::PreparedEvidenceAttachment;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedContentDependency {
    pub binding: String,
    pub canonical_ref: String,
    pub resolution: ryeos_engine::resolution::RetainedResolutionOutput,
    /// Canonical complete invocation-selected product set for this dependency.
    /// An empty set preserves the literal-only path. The application resolves
    /// and verifies every witness atomically against one dependency D0 before
    /// portable content admission consumes the dependency.
    pub product_selections:
        Vec<ryeos_state::external_content::products::composition::ProductSelection>,
    pub targets: Vec<String>,
    pub executable_search: Vec<ryeos_handler_protocol::ExecutableSearchPathEntryWire>,
    pub external_content_policy: ryeos_engine::runtime_registry::LaunchContentExternalPolicy,
    /// Exact signed target-kind ceilings. Recovery uses these captured facts,
    /// never a newer kind schema at the same name. Evidence has a separate grant.
    pub target_content_contracts:
        BTreeMap<String, ryeos_engine::kind_registry::KindExternalContentDecl>,
}

impl PreparedContentDependency {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !valid_ref_binding_name(&self.binding) {
            anyhow::bail!("prepared content dependency binding is not canonical");
        }
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&self.canonical_ref)?;
        if canonical.to_string() != self.canonical_ref
            || canonical.suffix.is_some()
            || self.resolution.root_ref() != self.canonical_ref
            || self.targets.is_empty()
            || self.targets.windows(2).any(|pair| pair[0] >= pair[1])
        {
            anyhow::bail!("prepared content dependency identity is inconsistent");
        }
        let restored = self.resolution.restore();
        if restored.root.source_space == ryeos_engine::contracts::ItemSpace::Node
            || restored.effective_trust_class == ryeos_engine::resolution::TrustClass::TrustedNode
            || restored.root.signer_fingerprint.is_none()
        {
            anyhow::bail!("prepared content dependency is not signed portable content");
        }
        if self.external_content_policy.max_declarations == 0 {
            anyhow::bail!("prepared content dependency has no declaration ceiling");
        }
        if self.target_content_contracts.keys().ne(self.targets.iter()) {
            anyhow::bail!("prepared content dependency target contracts disagree with its targets");
        }
        ryeos_state::external_content::products::composition::validate_product_selections(
            &self.product_selections,
        )?;
        let mut searches = BTreeSet::new();
        for entry in &self.executable_search {
            if entry.realization_id.is_empty()
                || entry.realization_id.len() > 64
                || !entry.realization_id.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'-')
                })
                || (entry.relative_directory != "."
                    && ryeos_state::objects::validate_canonical_project_relative_path(
                        &entry.relative_directory,
                    )
                    .is_err())
                || !searches.insert((
                    entry.realization_id.as_str(),
                    entry.relative_directory.as_str(),
                ))
            {
                anyhow::bail!("prepared executable-search entry is not canonical");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedEnvironmentContribution {
    pub targets: Vec<String>,
    pub variables: BTreeMap<String, ryeos_handler_protocol::LaunchEnvironmentValueWire>,
}

impl PreparedEnvironmentContribution {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.targets.is_empty() || self.targets.windows(2).any(|pair| pair[0] >= pair[1]) {
            anyhow::bail!("prepared environment contribution target set is not canonical");
        }
        for (name, value) in &self.variables {
            validate_launch_environment_binding(name, value)?;
        }
        Ok(())
    }
}

fn validate_launch_environment_binding(
    name: &str,
    value: &ryeos_handler_protocol::LaunchEnvironmentValueWire,
) -> anyhow::Result<()> {
    ryeos_state::objects::validate_session_process_environment_name(name)?;
    use ryeos_handler_protocol::LaunchEnvironmentValueWire;
    match value {
        LaunchEnvironmentValueWire::Literal { value } => {
            if value.len() > 4096 || value.chars().any(char::is_control) {
                anyhow::bail!("prepared literal environment value is not bounded");
            }
        }
        LaunchEnvironmentValueWire::ContentPath {
            content_dependency,
            realization_id,
            relative_path,
            ..
        } => {
            if !valid_ref_binding_name(content_dependency)
                || realization_id.is_empty()
                || realization_id.len() > 64
                || !realization_id.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'-')
                })
                || ryeos_state::objects::validate_session_process_environment_relative_path(
                    relative_path,
                )
                .is_err()
            {
                anyhow::bail!("prepared realization environment path is not canonical");
            }
        }
        LaunchEnvironmentValueWire::RuntimeViewDirectory { relative_path } => {
            if ryeos_state::objects::validate_session_process_environment_relative_path(
                relative_path,
            )
            .is_err()
            {
                anyhow::bail!("prepared runtime-view environment path is not canonical");
            }
        }
        LaunchEnvironmentValueWire::DeliveredSecret { name } => {
            if ryeos_state::objects::validate_session_process_environment_name(name).is_err() {
                anyhow::bail!("prepared delivered-secret name is protected or invalid");
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedExecutionDependency {
    pub canonical_ref: String,
    pub resolution: ryeos_engine::resolution::ResolutionOutput,
    /// Invocation-selected testimony for product slots authored by this exact
    /// executable dependency. Admission remains with the dependency owner;
    /// the launch preparer only binds the caller's selectors to its signed
    /// dependency name and slot inventory.
    pub product_selections:
        Vec<ryeos_state::external_content::products::composition::ProductSelection>,
    /// Engine-verified root facts required to compile the already-captured
    /// definition into a direct mechanical plan. The root bytes themselves
    /// come from `resolution.root.raw_content`; this projection never grants
    /// permission to reopen `source_path` after admission.
    pub subject: PreparedExecutionDependencySubject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedExecutionDependencySubject {
    pub source_path: std::path::PathBuf,
    pub source_space: ryeos_engine::contracts::ItemSpace,
    pub source_root: ryeos_engine::contracts::ItemSourceRoot,
    pub resolved_from: String,
    pub materialized_project_root: Option<std::path::PathBuf>,
    pub subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority,
    pub raw_content_digest: String,
    pub content_hash: String,
    pub signature_header: Option<ryeos_engine::contracts::SignatureHeader>,
    pub source_format: ryeos_engine::contracts::ResolvedSourceFormat,
    pub metadata: ryeos_engine::contracts::ItemMetadata,
    pub signer: Option<ryeos_engine::contracts::SignerFingerprint>,
    pub trust_class: ryeos_engine::contracts::TrustClass,
}

impl PreparedExecutionDependency {
    pub fn validate(&self) -> anyhow::Result<()> {
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&self.canonical_ref)?;
        if canonical.to_string() != self.canonical_ref
            || canonical.suffix.is_some()
            || self.resolution.root.resolved_ref != self.canonical_ref
            || self.resolution.root.source_path != self.subject.source_path
            || self.resolution.root.source_space != self.subject.source_space
            || self.resolution.root.source_root != self.subject.source_root
            || self.resolution.root.raw_content_digest != self.subject.raw_content_digest
            || self.resolution.root.source_content_digest != self.subject.content_hash
            || self.resolution.root.signer_fingerprint
                != self.subject.signer.as_ref().map(|signer| signer.0.clone())
            || self.subject.subject_resolution_authority
                != ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
            || self.subject.materialized_project_root.is_some()
        {
            anyhow::bail!("prepared execution dependency root authority is inconsistent");
        }
        if self.subject.source_space != ryeos_engine::contracts::ItemSpace::Bundle
            || self.resolution.effective_trust_class
                != ryeos_engine::resolution::TrustClass::TrustedBundle
            || self.subject.trust_class != ryeos_engine::contracts::TrustClass::Trusted
        {
            anyhow::bail!("prepared execution dependency is not exact trusted-bundle content");
        }
        if lillux::sha256_hex(self.resolution.root.raw_content.as_bytes())
            != self.subject.raw_content_digest
        {
            anyhow::bail!("prepared execution dependency root bytes changed");
        }
        ryeos_state::external_content::products::composition::validate_product_selections(
            &self.product_selections,
        )?;
        Ok(())
    }

    /// Rebuild the engine's verified-root carrier strictly from the captured
    /// launch authority. Plan compilation must pair this with
    /// `resolution.root.raw_content`; it must never read `source_path`.
    pub fn captured_verified_subject(
        &self,
    ) -> anyhow::Result<ryeos_engine::contracts::VerifiedItem> {
        self.validate()?;
        let canonical_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(&self.canonical_ref)?;
        Ok(ryeos_engine::contracts::VerifiedItem {
            resolved: ryeos_engine::contracts::ResolvedItem {
                logical_project: ryeos_engine::contracts::unestablished_project(
                    &self.subject.subject_resolution_authority,
                ),
                canonical_ref: canonical_ref.clone(),
                kind: canonical_ref.kind,
                source_path: self.subject.source_path.clone(),
                source_space: self.subject.source_space,
                source_root: self.subject.source_root.clone(),
                resolved_from: self.subject.resolved_from.clone(),
                shadowed: Vec::new(),
                probed_absent: Vec::new(),
                materialized_project_root: self.subject.materialized_project_root.clone(),
                subject_resolution_authority: self.subject.subject_resolution_authority.clone(),
                raw_content_digest: self.subject.raw_content_digest.clone(),
                content_hash: self.subject.content_hash.clone(),
                signature_header: self.subject.signature_header.clone(),
                source_format: self.subject.source_format.clone(),
                metadata: self.subject.metadata.clone(),
            },
            signer: self.subject.signer.clone(),
            trust_class: self.subject.trust_class,
            pinned_version: None,
        })
    }
}

pub type PreparedFinancialAuthority = ryeos_accounting::AdmittedFinancialAuthority;
pub use ryeos_accounting::SpendBoundClass as SealedSpendBound;
const MAX_FINANCIAL_AUTHORITY_BYTES: usize = 64 * 1024;

pub struct PrepareRuntimeLaunchRequest<'a> {
    pub engine: &'a ryeos_engine::engine::Engine,
    pub runtime: &'a VerifiedRuntime,
    pub primary: &'a ResolutionOutput,
    pub ref_bindings: &'a BTreeMap<String, String>,
    /// Bounded invocation control keyed by the exact content-dependency
    /// binding. This is deliberately absent from `LaunchPrepareRequest`, whose
    /// handler remains a pure projection of signed item/config inputs.
    pub product_selections:
        &'a ryeos_state::external_content::products::composition::ProductSelectionInputs,
    pub roots: &'a ResolutionRoots,
    pub parsers: &'a ParserDispatcher,
    /// Exact trust half of the same effective request snapshot as `parsers`.
    pub trust_store: &'a ryeos_engine::trust::TrustStore,
    pub principal: &'a EffectivePrincipal,
    /// Exact subject authority for this preparation. Cached managed launch
    /// additionally supplies the matching admitted materialization below;
    /// threadless diagnostics are limited to Projectless or LiveFs.
    pub subject_resolution_authority: &'a ryeos_engine::contracts::SubjectResolutionAuthority,
    /// Shared content-addressed resolution service for binding closures.
    /// Threadless preflight may omit it; authoritative managed launch provides
    /// the exact provenance and materialization lease.
    pub resolution_cache: Option<PreparedResolutionCacheContext<'a>>,
    pub ref_binding_resolution_timings:
        Option<&'a ryeos_app::launch_stage_timings::LaunchStageTimings>,
    /// Current node policy, whose launch_trust section widens the runtime's
    /// primary trust list within what the primary's kind lets an operator
    /// admit. Diagnostics without a node pass `None` and judge against the
    /// runtime's own list.
    pub node_policy:
        Option<&'a std::sync::Arc<ryeos_node_runtime::node_policy::NodePolicySnapshot>>,
}

#[derive(Clone, Copy)]
pub struct PreparedResolutionCacheContext<'a> {
    pub cache: &'a std::sync::Arc<ryeos_app::resolution_cache::ResolutionCache>,
    pub materialization: &'a ryeos_app::resolution_cache::ResolutionMaterializationBinding,
    pub generation_identity: &'a str,
    pub plan_context_identity: &'a str,
}

/// Exact immutable authority legs required to reuse launch-preparer output.
///
/// This contains no invocation identity or authorization result. Principal
/// authorization is re-evaluated while building [`PreparedRuntimeLaunchInputs`]
/// for every launch, before this authority is used.
pub struct PreparedLaunchSkeletonAuthority<'a> {
    pub subject_resolution_authority: &'a ryeos_engine::contracts::SubjectResolutionAuthority,
    pub execution_project_authority: &'a ryeos_state::objects::ExecutionProjectAuthority,
    pub lifecycle_authority: &'a ryeos_state::objects::ExecutionLifecycleAuthority,
    pub protocol: &'a ryeos_engine::protocols::VerifiedProtocol,
    pub executor_chain_identity: &'a str,
    pub request_engine_generation_identity: &'a str,
    pub effective_trust_identity: &'a str,
}

#[derive(Clone)]
struct OwnedPreparedLaunchSkeletonAuthority {
    subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority,
    execution_project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    protocol: ryeos_engine::protocols::VerifiedProtocol,
    executor_chain_identity: String,
    request_engine_generation_identity: String,
    effective_trust_identity: String,
}

impl OwnedPreparedLaunchSkeletonAuthority {
    fn capture(authority: &PreparedLaunchSkeletonAuthority<'_>) -> Self {
        Self {
            subject_resolution_authority: authority.subject_resolution_authority.clone(),
            execution_project_authority: authority.execution_project_authority.clone(),
            lifecycle_authority: *authority.lifecycle_authority,
            protocol: authority.protocol.clone(),
            executor_chain_identity: authority.executor_chain_identity.to_owned(),
            request_engine_generation_identity: authority
                .request_engine_generation_identity
                .to_owned(),
            effective_trust_identity: authority.effective_trust_identity.to_owned(),
        }
    }
}

#[derive(Clone)]
struct PreparedRuntimeLaunchInputs {
    primary: LaunchPreparedItemWire,
    effective_ref_bindings: BTreeMap<String, String>,
    product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    binding_wires: BTreeMap<String, LaunchPreparedItemWire>,
    binding_records: BTreeMap<String, RefBindingLaunchRecord>,
    binding_resolutions: BTreeMap<String, ryeos_engine::resolution::ResolutionOutput>,
    config_inputs: BTreeMap<String, LaunchConfigSnapshotWire>,
    config_dependency_proof: ryeos_engine::launch_config::LaunchConfigDependencyProof,
    principal: EffectivePrincipal,
}

struct OwnedPreparedResolutionCacheContext {
    cache: std::sync::Arc<ryeos_app::resolution_cache::ResolutionCache>,
    materialization: ryeos_app::resolution_cache::ResolutionMaterializationBinding,
    generation_identity: String,
    plan_context_identity: String,
}

struct OwnedPrepareRuntimeLaunchRequest {
    engine: ryeos_engine::engine::Engine,
    runtime: VerifiedRuntime,
    primary: ResolutionOutput,
    ref_bindings: BTreeMap<String, String>,
    product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    roots: ResolutionRoots,
    parsers: ParserDispatcher,
    trust_store: ryeos_engine::trust::TrustStore,
    principal: EffectivePrincipal,
    subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority,
    resolution_cache: Option<OwnedPreparedResolutionCacheContext>,
    ref_binding_resolution_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    node_policy: Option<std::sync::Arc<ryeos_node_runtime::node_policy::NodePolicySnapshot>>,
}

impl OwnedPrepareRuntimeLaunchRequest {
    fn capture(request: &PrepareRuntimeLaunchRequest<'_>) -> Self {
        Self {
            engine: request.engine.clone(),
            runtime: request.runtime.clone(),
            primary: request.primary.clone(),
            ref_bindings: request.ref_bindings.clone(),
            product_selections: request.product_selections.clone(),
            roots: request.roots.clone(),
            parsers: request.parsers.clone(),
            trust_store: request.trust_store.clone(),
            principal: request.principal.clone(),
            subject_resolution_authority: request.subject_resolution_authority.clone(),
            resolution_cache: request.resolution_cache.map(|context| {
                OwnedPreparedResolutionCacheContext {
                    cache: std::sync::Arc::clone(context.cache),
                    materialization: context.materialization.clone(),
                    generation_identity: context.generation_identity.to_owned(),
                    plan_context_identity: context.plan_context_identity.to_owned(),
                }
            }),
            ref_binding_resolution_timings: request.ref_binding_resolution_timings.cloned(),
            node_policy: request.node_policy.cloned(),
        }
    }

    fn with_request<T>(&self, operation: impl FnOnce(&PrepareRuntimeLaunchRequest<'_>) -> T) -> T {
        let cache_context =
            self.resolution_cache
                .as_ref()
                .map(|context| PreparedResolutionCacheContext {
                    cache: &context.cache,
                    materialization: &context.materialization,
                    generation_identity: &context.generation_identity,
                    plan_context_identity: &context.plan_context_identity,
                });
        operation(&PrepareRuntimeLaunchRequest {
            engine: &self.engine,
            runtime: &self.runtime,
            primary: &self.primary,
            ref_bindings: &self.ref_bindings,
            product_selections: &self.product_selections,
            roots: &self.roots,
            parsers: &self.parsers,
            trust_store: &self.trust_store,
            principal: &self.principal,
            subject_resolution_authority: &self.subject_resolution_authority,
            resolution_cache: cache_context,
            ref_binding_resolution_timings: self.ref_binding_resolution_timings.as_ref(),
            node_policy: self.node_policy.as_ref(),
        })
    }
}

pub fn prepare_runtime_launch(
    request: PrepareRuntimeLaunchRequest<'_>,
) -> Result<PreparedRuntimeLaunch, DispatchError> {
    let inputs = prepare_runtime_launch_inputs(&request, None)?;
    let prepared = finish_runtime_launch_preparation(&request, &inputs)?;
    validate_prepared_project_result_requirement(request.runtime, &prepared)?;
    Ok(prepared)
}

/// Prepare one managed launch through the bounded secret-free skeleton cache.
///
/// Current principal authorization and ref-binding resolution run before every
/// lookup. Complete positive/negative config discovery is itself served by a
/// bounded content-addressed cache whose mutable roots are re-proved before
/// use. A hit skips only the deterministic launch-preparer handler and returns immutable static
/// output; capability filtering, secret reads, budget reservation,
/// cancellation, thread identity, and capsule construction remain downstream
/// per invocation.
pub async fn prepare_runtime_launch_cached(
    request: PrepareRuntimeLaunchRequest<'_>,
    authority: PreparedLaunchSkeletonAuthority<'_>,
) -> Result<PreparedRuntimeLaunch, DispatchError> {
    let runtime = request.runtime;
    let engine = request.engine;
    let prepared = prepare_runtime_launch_cached_inner(request, authority).await?;
    admit_prepared_worker_depth(&runtime.yaml, &engine.protocols, &prepared)?;
    Ok(prepared)
}

/// For a runtime that delegates its recording depth to the worker it launches,
/// admit the depth against the resolved worker's own signed declarations.
/// Runs on every fresh launch and again on recovery from the retained
/// prepared launch; a runtime that judges its own depth is admitted earlier
/// and is untouched here.
pub(crate) fn admit_prepared_worker_depth(
    runtime: &ryeos_engine::runtime_registry::RuntimeYaml,
    protocols: &ryeos_engine::protocols::ProtocolRegistry,
    prepared: &PreparedRuntimeLaunch,
) -> Result<(), DispatchError> {
    let workers: Vec<&Value> = prepared
        .execution_dependencies
        .values()
        .filter(|dependency| dependency.canonical_ref.starts_with("worker:"))
        .map(|dependency| &dependency.resolution.composed.composed)
        .collect();
    admit_worker_depth(runtime, protocols, &workers)
}

/// The judgement itself, over the composed descriptors of the launch's
/// resolved workers.
fn admit_worker_depth(
    runtime: &ryeos_engine::runtime_registry::RuntimeYaml,
    protocols: &ryeos_engine::protocols::ProtocolRegistry,
    workers: &[&Value],
) -> Result<(), DispatchError> {
    if runtime.recording_depth_judged_by.is_none() {
        return Ok(());
    }
    if workers.len() > 1 {
        return Err(DispatchError::RecordingDepthUnavailable {
            reason: "the launch resolved more than one worker".to_owned(),
        });
    }
    let Some(worker) = workers.first() else {
        return Err(DispatchError::RecordingDepthUnavailable {
            reason: "the launch resolved no worker to judge the recording depth".to_owned(),
        });
    };
    ryeos_engine::protocols::admit_delegated_worker_recording_depth(protocols, worker).map_err(
        |error| match error.code() {
            Some("recording_depth_foreign_protocol") => {
                DispatchError::RecordingDepthForeignProtocol {
                    reason: error.to_string(),
                }
            }
            _ => DispatchError::RecordingDepthUnavailable {
                reason: error.to_string(),
            },
        },
    )
}

async fn prepare_runtime_launch_cached_inner(
    request: PrepareRuntimeLaunchRequest<'_>,
    authority: PreparedLaunchSkeletonAuthority<'_>,
) -> Result<PreparedRuntimeLaunch, DispatchError> {
    let mut owned_request = OwnedPrepareRuntimeLaunchRequest::capture(&request);
    validate_prepared_skeleton_authority_pair(&authority)?;
    let mut authority_retries = 0_usize;
    'authority: loop {
        let prepared_config_roots = owned_request
            .engine
            .launch_config_roots(&owned_request.roots)
            .map_err(DispatchError::from_config_roots)?;
        let config_materialization = owned_request
            .resolution_cache
            .as_ref()
            .map(|context| context.materialization.clone());
        let config_set = load_launch_config_snapshot_cached(&owned_request, &authority).await?;
        let cache_generation = owned_request
            .engine
            .registered_bundle_generation_fingerprint();
        let cache_generation_epoch = owned_request.engine.registered_bundle_generation_epoch();
        let cache_retirement_scope = owned_request.runtime.canonical_ref.to_string();
        let owned_authority = OwnedPreparedLaunchSkeletonAuthority::capture(&authority);
        let (returned_request, inputs, cache_identity) = tokio::task::spawn_blocking(move || {
            let inputs = owned_request.with_request(|request| {
                prepare_runtime_launch_inputs(request, Some(&config_set))
            })?;
            let cache_identity = owned_request.with_request(|request| {
                prepared_launch_skeleton_key(request, &inputs, &owned_authority)
            })?;
            Ok::<_, DispatchError>((owned_request, inputs, cache_identity))
        })
        .await
        .map_err(|error| {
            DispatchError::Internal(anyhow::anyhow!(
                "runtime preparation blocking worker failed: {error}"
            ))
        })??;
        owned_request = returned_request;
        let cache_key = super::prepared_launch_cache::PreparedCacheKey {
            retirement_scope: cache_retirement_scope,
            generation: cache_generation,
            generation_epoch: cache_generation_epoch,
            identity: cache_identity,
        };
        match super::prepared_launch_cache::cache().begin(cache_key.clone()) {
            super::prepared_launch_cache::Lookup::Hit {
                skeleton,
                entry_bytes,
            } => {
                // Revalidate the dependency proof captured from this launch's
                // active roots, not the cached skeleton's original
                // materialization paths. The stable proof digest is in the
                // key, so identical pinned generations share the entry even
                // after an earlier temporary checkout is reclaimed.
                let proof_status = prepared_config_proof_status(
                    &inputs.config_dependency_proof,
                    &prepared_config_roots,
                    config_materialization.as_ref(),
                )
                .await?;
                if proof_status != ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    super::prepared_launch_cache::cache().discard_if_same(
                        &cache_key,
                        &skeleton,
                        super::prepared_launch_cache::CacheReason::AuthorityRevalidationFailed,
                    );
                    consume_prepared_proof_status(proof_status, &mut authority_retries)?;
                    continue 'authority;
                }
                super::prepared_launch_cache::emit_metric(
                    super::prepared_launch_cache::CacheOutcome::Hit,
                    super::prepared_launch_cache::CacheReason::Ready,
                    entry_bytes,
                    0,
                );
                validate_prepared_project_result_requirement(
                    &owned_request.runtime,
                    &skeleton.prepared,
                )?;
                return Ok(skeleton.prepared.clone());
            }
            super::prepared_launch_cache::Lookup::Wait { pending } => {
                let wait_started = Instant::now();
                let Some(skeleton) = pending.wait().await.map_err(DispatchError::Shared)? else {
                    consume_mutable_prepared_authority_retry(&mut authority_retries)?;
                    continue 'authority;
                };
                let proof_status = prepared_config_proof_status(
                    &inputs.config_dependency_proof,
                    &prepared_config_roots,
                    config_materialization.as_ref(),
                )
                .await?;
                if proof_status != ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    super::prepared_launch_cache::cache().discard_if_same(
                        &cache_key,
                        &skeleton,
                        super::prepared_launch_cache::CacheReason::AuthorityRevalidationFailed,
                    );
                    consume_prepared_proof_status(proof_status, &mut authority_retries)?;
                    continue 'authority;
                }
                super::prepared_launch_cache::emit_metric(
                    super::prepared_launch_cache::CacheOutcome::Hit,
                    super::prepared_launch_cache::CacheReason::SingleFlight,
                    0,
                    wait_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                );
                validate_prepared_project_result_requirement(
                    &owned_request.runtime,
                    &skeleton.prepared,
                )?;
                return Ok(skeleton.prepared.clone());
            }
            super::prepared_launch_cache::Lookup::Build(fill) => {
                let finish_engine = owned_request.engine.clone();
                let finish_runtime = owned_request.runtime.clone();
                let finish_inputs = inputs.clone();
                let loaded = tokio::task::spawn_blocking(move || {
                    let prepared = finish_runtime_launch_preparation_parts(
                        &finish_engine,
                        &finish_runtime,
                        &finish_inputs.effective_ref_bindings,
                        &finish_inputs,
                    )?;
                    let serialized_bytes = serde_json::to_vec(&prepared)
                        .map(|serialized| serialized.len())
                        .unwrap_or(usize::MAX);
                    Ok::<_, DispatchError>((prepared, serialized_bytes))
                })
                .await
                .map_err(|error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "runtime launch-preparer blocking worker failed: {error}"
                    ))
                })
                .and_then(|result| result);
                let (prepared, serialized_bytes) = match loaded {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        return Err(DispatchError::Shared(fill.fail(error)));
                    }
                };
                let proof_status = match prepared_config_proof_status(
                    &inputs.config_dependency_proof,
                    &prepared_config_roots,
                    config_materialization.as_ref(),
                )
                .await
                {
                    Ok(valid) => valid,
                    Err(error) => {
                        return Err(DispatchError::Shared(fill.fail(error)));
                    }
                };
                if proof_status != ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    if let Err(error) =
                        consume_prepared_proof_status(proof_status, &mut authority_retries)
                    {
                        return Err(DispatchError::Shared(fill.fail(error)));
                    }
                    fill.cancel();
                    continue 'authority;
                }
                let skeleton = fill.complete(
                    super::prepared_launch_cache::PreparedManagedLaunchSkeleton { prepared },
                    serialized_bytes,
                );
                super::prepared_launch_cache::emit_metric(
                    super::prepared_launch_cache::CacheOutcome::Miss,
                    super::prepared_launch_cache::CacheReason::Cold,
                    0,
                    0,
                );
                validate_prepared_project_result_requirement(
                    &owned_request.runtime,
                    &skeleton.prepared,
                )?;
                return Ok(skeleton.prepared.clone());
            }
            super::prepared_launch_cache::Lookup::Bypass => {
                super::prepared_launch_cache::emit_metric(
                    super::prepared_launch_cache::CacheOutcome::Bypass,
                    super::prepared_launch_cache::CacheReason::PendingCapacity,
                    0,
                    0,
                );
                let finish_engine = owned_request.engine.clone();
                let finish_runtime = owned_request.runtime.clone();
                let finish_inputs = inputs.clone();
                let prepared = tokio::task::spawn_blocking(move || {
                    finish_runtime_launch_preparation_parts(
                        &finish_engine,
                        &finish_runtime,
                        &finish_inputs.effective_ref_bindings,
                        &finish_inputs,
                    )
                })
                .await
                .map_err(|error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "runtime launch-preparer blocking worker failed: {error}"
                    ))
                })??;
                let proof_status = prepared_config_proof_status(
                    &inputs.config_dependency_proof,
                    &prepared_config_roots,
                    config_materialization.as_ref(),
                )
                .await?;
                if proof_status != ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    consume_prepared_proof_status(proof_status, &mut authority_retries)?;
                    continue 'authority;
                }
                validate_prepared_project_result_requirement(&owned_request.runtime, &prepared)?;
                return Ok(prepared);
            }
        }
    }
}

fn validate_prepared_skeleton_authority_pair(
    authority: &PreparedLaunchSkeletonAuthority<'_>,
) -> Result<(), DispatchError> {
    use ryeos_engine::contracts::SubjectResolutionAuthority;
    use ryeos_state::objects::{ExecutionProjectAuthority, PinnedProjectRealization};

    match (
        authority.subject_resolution_authority,
        authority.execution_project_authority,
    ) {
        (
            SubjectResolutionAuthority::Projectless,
            ExecutionProjectAuthority::Projectless { .. },
        ) => Ok(()),
        (SubjectResolutionAuthority::LiveFs, ExecutionProjectAuthority::LiveProject { .. }) => {
            Ok(())
        }
        (
            SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: subject_hash,
            },
            ExecutionProjectAuthority::PinnedGeneration {
                snapshot_hash,
                realization: PinnedProjectRealization::ReadOnly,
                ..
            },
        ) if subject_hash == snapshot_hash => Ok(()),
        (
            SubjectResolutionAuthority::CowWorkspace {
                base_snapshot_hash: subject_base,
                current_operational_generation: subject_current,
            },
            ExecutionProjectAuthority::PinnedGeneration {
                base_snapshot_hash,
                snapshot_hash,
                realization: PinnedProjectRealization::Cow { .. },
                ..
            },
        ) if subject_base == base_snapshot_hash && subject_current == snapshot_hash => Ok(()),
        _ => Err(preparation_error(
            "launch_config_authority_invariant",
            "prepared launch subject authority contradicts its execution project authority",
            LaunchPrepareErrorClass::Internal,
        )),
    }
}

fn consume_prepared_proof_status(
    status: ryeos_engine::launch_config::LaunchConfigProofStatus,
    authority_retries: &mut usize,
) -> Result<(), DispatchError> {
    match status {
        ryeos_engine::launch_config::LaunchConfigProofStatus::Current => return Ok(()),
        ryeos_engine::launch_config::LaunchConfigProofStatus::ImmutableAuthorityMismatch => {
            return Err(preparation_error(
                "launch_config_authority_invariant",
                "immutable admitted launch config authority failed exact revalidation",
                LaunchPrepareErrorClass::Internal,
            ));
        }
        ryeos_engine::launch_config::LaunchConfigProofStatus::MutableAuthorityChanged => {}
    }
    consume_mutable_prepared_authority_retry(authority_retries)
}

fn consume_mutable_prepared_authority_retry(
    authority_retries: &mut usize,
) -> Result<(), DispatchError> {
    *authority_retries = authority_retries.saturating_add(1);
    if *authority_retries >= 3 {
        return Err(preparation_error(
            "launch_config_authority_changed",
            "launch config authority changed repeatedly while preparing the managed launch",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    Ok(())
}

async fn prepared_config_proof_status(
    proof: &ryeos_engine::launch_config::LaunchConfigDependencyProof,
    roots: &ResolutionRoots,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
) -> Result<ryeos_engine::launch_config::LaunchConfigProofStatus, DispatchError> {
    let proof = proof.clone();
    let roots = roots.clone();
    let materialization = materialization.cloned();
    tokio::task::spawn_blocking(move || {
        let project = match materialization.as_ref() {
            Some(binding) => match binding.authoritative_project_content() {
                Ok(project) => project.map(|(root, content)| {
                    (
                        root,
                        content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
                    )
                }),
                Err(_) => {
                    return ryeos_engine::launch_config::LaunchConfigProofStatus::ImmutableAuthorityMismatch;
                }
            },
            None => None,
        };
        proof.revalidate_under_authority_status(&roots, project)
    })
    .await
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "prepared launch config revalidation worker failed: {error}"
        ))
    })
}

fn launch_config_snapshot_cache() -> &'static crate::resolved_config_cache::SnapshotCache<
    ryeos_engine::launch_config::LaunchConfigSnapshotSet,
> {
    static CACHE: OnceLock<
        crate::resolved_config_cache::SnapshotCache<
            ryeos_engine::launch_config::LaunchConfigSnapshotSet,
        >,
    > = OnceLock::new();
    CACHE.get_or_init(crate::resolved_config_cache::SnapshotCache::default)
}

/// Load launch configuration whose project-space inputs are read through an
/// exact live project-content authority rather than by walking
/// `project_root`.
pub(crate) fn load_launch_config_set_under_project_content(
    declarations: &BTreeMap<String, ryeos_engine::runtime_registry::LaunchConfigInputDecl>,
    roots: &ResolutionRoots,
    parsers: &ParserDispatcher,
    engine: &ryeos_engine::engine::Engine,
    trust_store: &ryeos_engine::trust::TrustStore,
    project_root: &std::path::Path,
    project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
) -> Result<ryeos_engine::launch_config::LaunchConfigSnapshotSet, DispatchError> {
    ryeos_engine::launch_config::load_launch_config_snapshots_with_proof_under_project_authority(
        declarations,
        roots,
        parsers,
        &engine.parser_dispatcher,
        &engine.kinds,
        trust_store,
        &engine.node_trust_store,
        project_root,
        project_content,
    )
    .map_err(map_launch_config_error)
}

pub(crate) fn load_launch_config_set_under_current_authority(
    declarations: &BTreeMap<String, ryeos_engine::runtime_registry::LaunchConfigInputDecl>,
    roots: &ResolutionRoots,
    parsers: &ParserDispatcher,
    engine: &ryeos_engine::engine::Engine,
    trust_store: &ryeos_engine::trust::TrustStore,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
) -> Result<ryeos_engine::launch_config::LaunchConfigSnapshotSet, DispatchError> {
    let project = match materialization {
        Some(binding) => binding.authoritative_project_content().map_err(|error| {
            preparation_error(
                "launch_config_authority_invalid",
                format!("open admitted launch config authority: {error:#}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?,
        None => None,
    };
    match project {
        Some((project_root, content)) => {
            ryeos_engine::launch_config::load_launch_config_snapshots_with_proof_under_project_authority(
                declarations,
                roots,
                parsers,
                &engine.parser_dispatcher,
                &engine.kinds,
                trust_store,
                &engine.node_trust_store,
                project_root,
                content,
            )
        }
        None => ryeos_engine::launch_config::load_launch_config_snapshots_with_proof(
            declarations,
            roots,
            parsers,
            &engine.parser_dispatcher,
            &engine.kinds,
            trust_store,
            &engine.node_trust_store,
        ),
    }
    .map_err(map_launch_config_error)
}

async fn load_launch_config_snapshot_cached(
    request: &OwnedPrepareRuntimeLaunchRequest,
    authority: &PreparedLaunchSkeletonAuthority<'_>,
) -> Result<Arc<ryeos_engine::launch_config::LaunchConfigSnapshotSet>, DispatchError> {
    let roots = request
        .engine
        .launch_config_roots(&request.roots)
        .map_err(DispatchError::from_config_roots)?;
    let generation = request.engine.registered_bundle_generation_fingerprint();
    let generation_epoch = request.engine.registered_bundle_generation_epoch();
    let retirement_scope = request.runtime.canonical_ref.to_string();
    let declarations = request.runtime.yaml.launch_contract.config_inputs.clone();
    let subject_authority = authority.subject_resolution_authority.clone();
    let request_engine_generation_identity =
        authority.request_engine_generation_identity.to_owned();
    let effective_trust_identity = authority.effective_trust_identity.to_owned();
    let actual_trust_identity = request.trust_store.fingerprint();
    let parser_identity = request.parsers.fingerprint();
    let node_parser_identity = request.engine.parser_dispatcher.fingerprint();
    let kind_identity = request.engine.kinds.fingerprint().to_owned();
    let node_trust_identity = request.engine.node_trust_store.fingerprint();
    let key_roots = roots.clone();
    let key_declarations = declarations.clone();
    let key_retirement_scope = retirement_scope.clone();
    let key = tokio::task::spawn_blocking(move || {
        let include_live_paths = subject_authority.permits_mutable_revalidation();
        let root_identity = key_roots
            .ordered
            .iter()
            .map(|root| {
                serde_json::json!({
                    "label": root.label,
                    "space": root.space,
                    "live_path": include_live_paths.then(|| root.ai_root.clone()),
                })
            })
            .collect::<Vec<_>>();
        let value = serde_json::json!({
            "schema_version": 1,
            "declarations": key_declarations,
            "subject_authority": subject_authority,
            "request_engine_generation_identity": request_engine_generation_identity,
            "effective_trust_identity": effective_trust_identity,
            "actual_trust_identity": actual_trust_identity,
            "parser_identity": parser_identity,
            "node_parser_identity": node_parser_identity,
            "kind_identity": kind_identity,
            "node_trust_identity": node_trust_identity,
            "roots": root_identity,
        });
        let canonical = lillux::canonical_json(&value).map_err(|error| {
            preparation_error(
                "launch_config_cache_key_invalid",
                format!("canonicalize launch config cache key: {error}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        Ok::<_, DispatchError>(crate::resolved_config_cache::SnapshotCacheKey {
            namespace: "managed_launch",
            retirement_scope: key_retirement_scope,
            generation,
            generation_epoch,
            identity: lillux::sha256_hex(canonical.as_bytes()),
        })
    })
    .await
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "launch config cache-key worker failed: {error}"
        ))
    })??;
    let config_materialization = request
        .resolution_cache
        .as_ref()
        .map(|context| context.materialization.clone());

    let mut authority_retries = 0_usize;
    loop {
        match launch_config_snapshot_cache().begin(key.clone()) {
            crate::resolved_config_cache::Lookup::Hit { value, entry_bytes } => {
                let status =
                    launch_config_hit_status(&value, &roots, config_materialization.as_ref())
                        .await?;
                if status == ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    crate::resolved_config_cache::emit_metric(
                        key.namespace,
                        crate::resolved_config_cache::CacheOutcome::Hit,
                        crate::resolved_config_cache::CacheReason::Ready,
                        entry_bytes,
                        0,
                    );
                    return Ok(value);
                }
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Eviction,
                    crate::resolved_config_cache::CacheReason::StaleProof,
                    entry_bytes,
                    0,
                );
                launch_config_snapshot_cache().discard_if_same(&key, &value);
                consume_prepared_proof_status(status, &mut authority_retries)?;
            }
            crate::resolved_config_cache::Lookup::Wait { pending } => {
                let wait_started = Instant::now();
                let value = match pending.wait().await {
                    Ok(Some(value)) => value,
                    Ok(None) => {
                        consume_mutable_prepared_authority_retry(&mut authority_retries)?;
                        continue;
                    }
                    Err(error) => return Err(DispatchError::Shared(error)),
                };
                let status =
                    launch_config_hit_status(&value, &roots, config_materialization.as_ref())
                        .await?;
                if status == ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    crate::resolved_config_cache::emit_metric(
                        key.namespace,
                        crate::resolved_config_cache::CacheOutcome::Hit,
                        crate::resolved_config_cache::CacheReason::SingleFlight,
                        0,
                        wait_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    );
                    return Ok(value);
                }
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Eviction,
                    crate::resolved_config_cache::CacheReason::StaleProof,
                    0,
                    wait_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                );
                launch_config_snapshot_cache().discard_if_same(&key, &value);
                consume_prepared_proof_status(status, &mut authority_retries)?;
            }
            crate::resolved_config_cache::Lookup::Build(fill) => {
                let engine = request.engine.clone();
                let parsers = request.parsers.clone();
                let trust_store = request.trust_store.clone();
                let load_roots = roots.clone();
                let load_declarations = declarations.clone();
                let load_materialization = config_materialization.clone();
                let loaded = tokio::task::spawn_blocking(move || {
                    let snapshot = load_launch_config_set_under_current_authority(
                        &load_declarations,
                        &load_roots,
                        &parsers,
                        &engine,
                        &trust_store,
                        load_materialization.as_ref(),
                    )?;
                    let estimated_bytes = snapshot.estimated_bytes();
                    Ok::<_, DispatchError>((snapshot, estimated_bytes))
                })
                .await
                .map_err(|error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "launch config blocking worker failed: {error}"
                    ))
                })
                .and_then(|result| result);
                let (snapshot, estimated_bytes) = match loaded {
                    Ok(loaded) => loaded,
                    Err(error) => {
                        let error = fill.fail(error);
                        return Err(DispatchError::Shared(error));
                    }
                };
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Miss,
                    crate::resolved_config_cache::CacheReason::Cold,
                    estimated_bytes,
                    0,
                );
                let authority_status = match launch_config_hit_status(
                    &Arc::new(snapshot.clone()),
                    &roots,
                    config_materialization.as_ref(),
                )
                .await
                {
                    Ok(valid) => valid,
                    Err(error) => return Err(DispatchError::Shared(fill.fail(error))),
                };
                if authority_status != ryeos_engine::launch_config::LaunchConfigProofStatus::Current
                {
                    if let Err(error) =
                        consume_prepared_proof_status(authority_status, &mut authority_retries)
                    {
                        return Err(DispatchError::Shared(fill.fail(error)));
                    }
                    fill.cancel();
                    continue;
                }
                return Ok(fill.complete(snapshot, estimated_bytes));
            }
            crate::resolved_config_cache::Lookup::Bypass => {
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Bypass,
                    crate::resolved_config_cache::CacheReason::PendingCapacity,
                    0,
                    0,
                );
                let engine = request.engine.clone();
                let parsers = request.parsers.clone();
                let trust_store = request.trust_store.clone();
                let load_roots = roots.clone();
                let load_declarations = declarations.clone();
                let load_materialization = config_materialization.clone();
                let snapshot = tokio::task::spawn_blocking(move || {
                    load_launch_config_set_under_current_authority(
                        &load_declarations,
                        &load_roots,
                        &parsers,
                        &engine,
                        &trust_store,
                        load_materialization.as_ref(),
                    )
                })
                .await
                .map_err(|error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "launch config blocking worker failed: {error}"
                    ))
                })??;
                let snapshot = Arc::new(snapshot);
                let status =
                    launch_config_hit_status(&snapshot, &roots, config_materialization.as_ref())
                        .await?;
                if status == ryeos_engine::launch_config::LaunchConfigProofStatus::Current {
                    return Ok(snapshot);
                }
                consume_prepared_proof_status(status, &mut authority_retries)?;
            }
        }
        if authority_retries >= 3 {
            return Err(preparation_error(
                "launch_config_authority_changed",
                "launch config authority changed repeatedly while loading its verified snapshot",
                LaunchPrepareErrorClass::Internal,
            ));
        }
    }
}

async fn launch_config_hit_status(
    snapshot: &Arc<ryeos_engine::launch_config::LaunchConfigSnapshotSet>,
    roots: &ResolutionRoots,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
) -> Result<ryeos_engine::launch_config::LaunchConfigProofStatus, DispatchError> {
    let snapshot = snapshot.clone();
    let roots = roots.clone();
    let materialization = materialization.cloned();
    tokio::task::spawn_blocking(move || {
        let project = match materialization.as_ref() {
            Some(binding) => match binding.authoritative_project_content() {
                Ok(project) => project.map(|(root, content)| {
                    (
                        root,
                        content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
                    )
                }),
                Err(_) => {
                    return ryeos_engine::launch_config::LaunchConfigProofStatus::ImmutableAuthorityMismatch;
                }
            },
            None => None,
        };
        snapshot
            .dependency_proof
            .revalidate_under_authority_status(&roots, project)
    })
    .await
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "launch config revalidation worker failed: {error}"
        ))
    })
}

/// Resolve the effective ref-binding coordinates under the runtime's signed
/// source declaration. This performs no item resolution and grants no
/// authority: the existing binding loop below still parses, authorizes,
/// resolves, and trust-checks every resulting coordinate. `primary_ref` is
/// the verified primary's canonical ref, the default for a
/// `caller_or_primary_ref` binding the caller leaves out.
pub(crate) fn project_effective_ref_bindings(
    declarations: &BTreeMap<String, ryeos_engine::runtime_registry::RefBindingDecl>,
    primary_ref: &str,
    primary: &Value,
    caller: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, DispatchError> {
    for name in caller.keys() {
        if !declarations.contains_key(name) {
            return Err(preparation_error_with_binding(
                "invalid_ref_binding",
                format!("ref binding `{name}` is not declared by the selected runtime"),
                LaunchPrepareErrorClass::Caller,
                Some(name.clone()),
            ));
        }
    }
    let mut effective = BTreeMap::new();
    for (name, declaration) in declarations {
        use ryeos_engine::runtime_registry::RefBindingSource;
        let projected = match &declaration.source {
            RefBindingSource::Caller => caller.get(name).cloned(),
            RefBindingSource::CallerOrPrimaryRef => Some(
                caller
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| primary_ref.to_owned()),
            ),
            RefBindingSource::PrimaryField { path } => {
                let mut value = Some(primary);
                for field in path {
                    let Some(current) = value else {
                        break;
                    };
                    let object = current.as_object().ok_or_else(|| {
                        preparation_error_with_binding(
                            "ref_binding_primary_field_invalid",
                            format!(
                                "signed primary path for ref binding `{name}` crosses a non-object value"
                            ),
                            LaunchPrepareErrorClass::Configuration,
                            Some(name.clone()),
                        )
                    })?;
                    value = object.get(field);
                }
                match value {
                    None => None,
                    Some(Value::String(value)) => Some(value.clone()),
                    Some(_) => {
                        return Err(preparation_error_with_binding(
                            "ref_binding_primary_field_invalid",
                            format!(
                                "signed primary field for ref binding `{name}` must be a string"
                            ),
                            LaunchPrepareErrorClass::Configuration,
                            Some(name.clone()),
                        ));
                    }
                }
            }
        };
        match (&declaration.source, projected, caller.get(name)) {
            (RefBindingSource::Caller | RefBindingSource::CallerOrPrimaryRef, Some(value), _) => {
                effective.insert(name.clone(), value);
            }
            (RefBindingSource::Caller | RefBindingSource::CallerOrPrimaryRef, None, _) => {}
            (RefBindingSource::PrimaryField { .. }, Some(projected), Some(supplied))
                if supplied != &projected =>
            {
                return Err(preparation_error_with_binding(
                    "ref_binding_source_contradiction",
                    format!("caller ref binding `{name}` contradicts the signed primary selection"),
                    LaunchPrepareErrorClass::Caller,
                    Some(name.clone()),
                ));
            }
            (RefBindingSource::PrimaryField { .. }, Some(projected), _) => {
                effective.insert(name.clone(), projected);
            }
            (RefBindingSource::PrimaryField { .. }, None, Some(_)) => {
                return Err(preparation_error_with_binding(
                    "ref_binding_source_undeclared",
                    format!(
                        "caller supplied ref binding `{name}` but the signed primary field is absent"
                    ),
                    LaunchPrepareErrorClass::Caller,
                    Some(name.clone()),
                ));
            }
            (RefBindingSource::PrimaryField { .. }, None, None) => {}
        }
    }
    for (name, declaration) in declarations {
        if declaration.required && !effective.contains_key(name) {
            return Err(preparation_error_with_binding(
                "ref_binding_required",
                format!(
                    "required ref binding `{name}` is missing; pass \
                     `--ref-binding {name}=<item ref>` on the CLI (or `ref_bindings` \
                     `{{\"{name}\": \"<item ref>\"}}` in the request)"
                ),
                LaunchPrepareErrorClass::Caller,
                Some(name.clone()),
            ));
        }
    }
    Ok(effective)
}

fn prepare_runtime_launch_inputs(
    request: &PrepareRuntimeLaunchRequest<'_>,
    cached_config_set: Option<&ryeos_engine::launch_config::LaunchConfigSnapshotSet>,
) -> Result<PreparedRuntimeLaunchInputs, DispatchError> {
    validate_ref_bindings(request.ref_bindings)?;
    ryeos_state::external_content::products::composition::validate_product_selection_inputs(
        request.product_selections,
    )
    .map_err(|error| {
        preparation_error(
            "product_selection_input_invalid",
            format!("{error:#}"),
            LaunchPrepareErrorClass::Caller,
        )
    })?;
    let contract = &request.runtime.yaml.launch_contract;
    let primary_allowed_trust = match request.node_policy {
        Some(node_policy) => {
            let primary_kind = ryeos_engine::canonical_ref::CanonicalRef::parse(
                &request.primary.root.resolved_ref,
            )
            .map_err(|error| {
                DispatchError::InvalidRef(
                    request.primary.root.resolved_ref.clone(),
                    error.to_string(),
                )
            })?
            .kind;
            super::launch_trust_gate::effective_launch_trust(
                &request.engine.kinds,
                node_policy,
                &primary_kind,
                Some(&contract.primary_allowed_trust),
            )?
            .admitted
        }
        None => contract.primary_allowed_trust.clone(),
    };
    validate_prepared_item(
        PreparedItemRole::Primary,
        &request.primary.root.resolved_ref,
        request.primary.root.source_space,
        request.primary.effective_trust_class,
        &contract.primary_allowed_kinds,
        &contract.primary_allowed_spaces,
        &primary_allowed_trust,
    )?;
    let effective_ref_bindings = project_effective_ref_bindings(
        &contract.ref_bindings,
        &request.primary.root.resolved_ref,
        &request.primary.composed.composed,
        request.ref_bindings,
    )?;
    validate_ref_bindings(&effective_ref_bindings)?;

    let mut binding_wires = BTreeMap::new();
    let mut binding_records = BTreeMap::new();
    let mut binding_resolutions = BTreeMap::new();
    let ref_binding_resolution_timer = request
        .ref_binding_resolution_timings
        .map(|timings| timings.nested("background_dispatch", "ref_binding_resolution"));
    for (name, raw_ref) in &effective_ref_bindings {
        let declaration = &contract.ref_bindings[name];
        let canonical =
            ryeos_engine::canonical_ref::CanonicalRef::parse(raw_ref).map_err(|_| {
                preparation_error_with_binding(
                    "invalid_ref_binding",
                    format!("ref binding `{name}` is not a canonical ref"),
                    LaunchPrepareErrorClass::Caller,
                    Some(name.clone()),
                )
            })?;
        if !declaration.allowed_kinds.contains(&canonical.kind) {
            return Err(preparation_error_with_binding(
                "ref_binding_kind_not_allowed",
                format!("binding `{name}` kind `{}` is not allowed", canonical.kind),
                LaunchPrepareErrorClass::Caller,
                Some(name.clone()),
            ));
        }
        let resolution = resolve_binding_closure(request, name, &canonical)?;
        // A binding is judged like the primary: the classes the runtime
        // declares for it, widened only by what node launch_trust policy
        // admits for the binding's own kind.
        binding_item_admitted(
            &request.engine.kinds,
            request.node_policy.map(|policy| &**policy),
            name,
            &resolution.root.resolved_ref,
            resolution.root.source_space,
            resolution.effective_trust_class,
            declaration,
        )?;
        binding_records.insert(
            name.clone(),
            RefBindingLaunchRecord {
                canonical_ref: canonical.to_string(),
                source_space: resolution.root.source_space,
                effective_trust_class: resolution.effective_trust_class,
                resolution: resolution.as_launched_digest(),
            },
        );
        binding_wires.insert(name.clone(), prepared_item_wire(&resolution)?);
        binding_resolutions.insert(name.clone(), resolution.as_ref().clone());
    }
    drop(ref_binding_resolution_timer);

    let loaded_config_set;
    let config_set = if let Some(config_set) = cached_config_set {
        config_set
    } else {
        let launch_config_roots = request
            .engine
            .launch_config_roots(request.roots)
            .map_err(DispatchError::from_config_roots)?;
        loaded_config_set = load_launch_config_set_under_current_authority(
            &contract.config_inputs,
            &launch_config_roots,
            request.parsers,
            request.engine,
            request.trust_store,
            request
                .resolution_cache
                .map(|context| context.materialization),
        )?;
        &loaded_config_set
    };
    Ok(PreparedRuntimeLaunchInputs {
        primary: prepared_item_wire(request.primary)?,
        effective_ref_bindings,
        product_selections: request.product_selections.clone(),
        binding_wires,
        binding_records,
        binding_resolutions,
        config_inputs: config_set.snapshots.clone(),
        config_dependency_proof: config_set.dependency_proof.clone(),
        principal: request.principal.clone(),
    })
}

fn resolve_binding_closure(
    request: &PrepareRuntimeLaunchRequest<'_>,
    name: &str,
    canonical: &ryeos_engine::canonical_ref::CanonicalRef,
) -> Result<std::sync::Arc<ResolutionOutput>, DispatchError> {
    let Some(cache_context) = request.resolution_cache else {
        let project_root = request
            .roots
            .authoritative_project_root()
            .map_err(|error| {
                preparation_error_with_binding(
                    "ref_binding_resolution_authority_invalid",
                    error.to_string(),
                    LaunchPrepareErrorClass::Internal,
                    Some(name.to_owned()),
                )
            })?
            .map(std::path::Path::to_path_buf);
        match request.subject_resolution_authority {
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless => {
                if project_root.is_some() {
                    return Err(preparation_error_with_binding(
                        "ref_binding_resolution_authority_invalid",
                        format!("projectless binding `{name}` unexpectedly has a project root"),
                        LaunchPrepareErrorClass::Internal,
                        Some(name.to_owned()),
                    ));
                }
            }
            ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs => {
                if project_root.is_none() {
                    return Err(preparation_error_with_binding(
                        "ref_binding_resolution_authority_invalid",
                        format!("live binding `{name}` has no project root"),
                        LaunchPrepareErrorClass::Internal,
                        Some(name.to_owned()),
                    ));
                }
            }
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration { .. }
            | ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace { .. } => {
                return Err(preparation_error_with_binding(
                    "ref_binding_resolution_authority_missing",
                    format!(
                        "content-addressed binding `{name}` requires an admitted project materialization authority"
                    ),
                    LaunchPrepareErrorClass::Internal,
                    Some(name.to_owned()),
                ));
            }
        }
        let (output, probed_absent) =
            ryeos_engine::resolution::run_effective_item_pipeline_with_probes(
                canonical,
                &request.engine.kinds,
                request.parsers,
                request.roots,
                request.trust_store,
                &request.engine.composers,
            )
            .map_err(|error| map_binding_resolution_error(name, error))?;
        let closure = ryeos_app::resolution_cache::ResolvedClosure::new_with_probes(
            output,
            request.subject_resolution_authority.clone(),
            project_root,
            None,
            probed_absent,
        )
        .map_err(|error| {
            preparation_error_with_binding(
                "ref_binding_resolution_invalid",
                format!("retain diagnostic ref binding `{name}`: {error:#}"),
                LaunchPrepareErrorClass::Internal,
                Some(name.to_owned()),
            )
        })?;
        if !closure
            .validates_current_diagnostic_authority()
            .map_err(|error| {
                preparation_error_with_binding(
                    "ref_binding_resolution_authority_invalid",
                    format!("validate diagnostic ref binding `{name}` authority: {error:#}"),
                    LaunchPrepareErrorClass::Internal,
                    Some(name.to_owned()),
                )
            })?
        {
            return Err(preparation_error_with_binding(
                "ref_binding_resolution_authority_changed",
                format!("diagnostic ref binding `{name}` changed during launch preparation"),
                LaunchPrepareErrorClass::Internal,
                Some(name.to_owned()),
            ));
        }
        return Ok(closure.output_arc());
    };
    if cache_context.materialization.subject_authority() != request.subject_resolution_authority {
        return Err(preparation_error_with_binding(
            "ref_binding_resolution_authority_mismatch",
            format!("binding `{name}` request and admitted materialization authorities differ"),
            LaunchPrepareErrorClass::Internal,
            Some(name.to_owned()),
        ));
    }
    let engine_generation = request.engine.registered_bundle_generation_fingerprint();
    if cache_context.generation_identity != engine_generation {
        return Err(preparation_error_with_binding(
            "ref_binding_resolution_generation_mismatch",
            format!("binding `{name}` cache generation differs from its request engine"),
            LaunchPrepareErrorClass::Internal,
            Some(name.to_owned()),
        ));
    }
    let cache_key = ryeos_app::resolution_cache::build_resolution_cache_key_from_identity(
        request.engine,
        canonical,
        cache_context.materialization.subject_authority().clone(),
        cache_context.materialization.active_project_root(),
        cache_context.plan_context_identity.to_owned(),
    );
    let build_closure = || {
        let project_content = cache_context
            .materialization
            .authoritative_project_content()
            .map_err(|error| {
                preparation_error_with_binding(
                    "ref_binding_resolution_authority_invalid",
                    format!("open admitted ref binding `{name}` authority: {error:#}"),
                    LaunchPrepareErrorClass::Internal,
                    Some(name.to_owned()),
                )
            })?;
        let resolution = match project_content {
            Some((project_root, content)) => {
                ryeos_engine::resolution::run_effective_item_pipeline_with_probes_under_project_authority(
                    canonical,
                    &request.engine.kinds,
                    request.parsers,
                    request.roots,
                    request.trust_store,
                    &request.engine.composers,
                    project_root,
                    content,
                )
            }
            None => ryeos_engine::resolution::run_effective_item_pipeline_with_probes(
                canonical,
                &request.engine.kinds,
                request.parsers,
                request.roots,
                request.trust_store,
                &request.engine.composers,
            ),
        };
        let (output, probed_absent) =
            resolution.map_err(|error| map_binding_resolution_error(name, error))?;
        let resolution_root = cache_context
            .materialization
            .active_project_root()
            .map(std::path::Path::to_path_buf);
        let closure = ryeos_app::resolution_cache::ResolvedClosure::new_with_probes(
            output,
            cache_context.materialization.subject_authority().clone(),
            resolution_root,
            cache_context
                .materialization
                .materialization_lifeline()
                .cloned(),
            probed_absent,
        )
        .map(std::sync::Arc::new)
        .map_err(|error| {
            preparation_error_with_binding(
                "ref_binding_resolution_invalid",
                format!("retain ref binding `{name}`: {error:#}"),
                LaunchPrepareErrorClass::Internal,
                Some(name.to_owned()),
            )
        })?;
        Ok::<_, DispatchError>(closure)
    };
    let mut mutable_authority_races = 0_usize;
    loop {
        match cache_context
            .cache
            .begin_admitted(&cache_key, cache_context.materialization)
            .map_err(|error| {
                preparation_error_with_binding(
                    "ref_binding_resolution_authority_invalid",
                    format!("resolve ref binding `{name}` cache authority: {error:#}"),
                    LaunchPrepareErrorClass::Internal,
                    Some(name.to_owned()),
                )
            })? {
            ryeos_app::resolution_cache::ResolutionLookup::Hit(cached) => {
                ryeos_app::resolution_cache::emit_resolution_cache_metric(
                    ryeos_app::resolution_cache::ResolutionCacheMetric::LaunchBinding,
                    ryeos_app::resolution_cache::ResolutionCachePhase::Binding,
                    ryeos_app::resolution_cache::ResolutionCacheOutcome::Hit,
                    Some(ryeos_app::resolution_cache::ResolutionCacheReason::Ready),
                    0,
                );
                return Ok(cached.output_arc());
            }
            ryeos_app::resolution_cache::ResolutionLookup::Wait(wait) => {
                ryeos_app::resolution_cache::emit_resolution_cache_metric(
                    ryeos_app::resolution_cache::ResolutionCacheMetric::LaunchBinding,
                    ryeos_app::resolution_cache::ResolutionCachePhase::Binding,
                    ryeos_app::resolution_cache::ResolutionCacheOutcome::SingleFlightWait,
                    None,
                    0,
                );
                match wait.wait_blocking().map_err(|error| {
                    error
                        .downcast::<DispatchError>()
                        .map(DispatchError::Shared)
                        .unwrap_or_else(|| {
                            preparation_error_with_binding(
                                "ref_binding_resolution_authority_invalid",
                                format!("ref binding `{name}` resolution failed: {error}"),
                                LaunchPrepareErrorClass::Internal,
                                Some(name.to_owned()),
                            )
                        })
                })? {
                    Some(published) => return Ok(published.output_arc()),
                    None => {
                        mutable_authority_races = mutable_authority_races.saturating_add(1);
                    }
                }
            }
            ryeos_app::resolution_cache::ResolutionLookup::Build(fill) => {
                ryeos_app::resolution_cache::emit_resolution_cache_metric(
                    ryeos_app::resolution_cache::ResolutionCacheMetric::LaunchBinding,
                    ryeos_app::resolution_cache::ResolutionCachePhase::Binding,
                    ryeos_app::resolution_cache::ResolutionCacheOutcome::Miss,
                    None,
                    0,
                );
                let closure = match build_closure() {
                    Ok(closure) => closure,
                    Err(error) => {
                        return Err(DispatchError::Shared(fill.fail_typed_error(error)));
                    }
                };
                let published = fill
                    .complete(closure.clone(), closure.probed_absent().to_vec())
                    .map_err(|error| {
                        preparation_error_with_binding(
                            "ref_binding_resolution_authority_invalid",
                            format!("ref binding `{name}` resolution failed: {error}"),
                            LaunchPrepareErrorClass::Internal,
                            Some(name.to_owned()),
                        )
                    })?;
                if let Some(published) = published {
                    return Ok(published.output_arc());
                }
                mutable_authority_races = mutable_authority_races.saturating_add(1);
            }
            ryeos_app::resolution_cache::ResolutionLookup::Bypass => {
                ryeos_app::resolution_cache::emit_resolution_cache_metric(
                    ryeos_app::resolution_cache::ResolutionCacheMetric::LaunchBinding,
                    ryeos_app::resolution_cache::ResolutionCachePhase::Binding,
                    ryeos_app::resolution_cache::ResolutionCacheOutcome::Bypass,
                    Some(ryeos_app::resolution_cache::ResolutionCacheReason::PendingCapacity),
                    0,
                );
                let closure = build_closure()?;
                if !cache_context
                    .materialization
                    .validates_closure(&closure)
                    .map_err(|error| {
                        preparation_error_with_binding(
                            "ref_binding_resolution_authority_invalid",
                            format!("validate uncached ref binding `{name}` authority: {error:#}"),
                            LaunchPrepareErrorClass::Internal,
                            Some(name.to_owned()),
                        )
                    })?
                {
                    return Err(preparation_error_with_binding(
                        "ref_binding_resolution_authority_changed",
                        format!("uncached ref binding `{name}` changed before launch preparation"),
                        LaunchPrepareErrorClass::Internal,
                        Some(name.to_owned()),
                    ));
                }
                return Ok(closure.output_arc());
            }
        }
        if mutable_authority_races > ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES
        {
            return Err(preparation_error_with_binding(
                "ref_binding_resolution_authority_unstable",
                format!("ref binding `{name}` changed repeatedly under live project authority"),
                LaunchPrepareErrorClass::Internal,
                Some(name.to_owned()),
            ));
        }
    }
}

fn finish_runtime_launch_preparation(
    request: &PrepareRuntimeLaunchRequest<'_>,
    inputs: &PreparedRuntimeLaunchInputs,
) -> Result<PreparedRuntimeLaunch, DispatchError> {
    finish_runtime_launch_preparation_parts(
        request.engine,
        request.runtime,
        &inputs.effective_ref_bindings,
        inputs,
    )
}

fn finish_runtime_launch_preparation_parts(
    engine: &ryeos_engine::engine::Engine,
    runtime: &VerifiedRuntime,
    ref_bindings: &BTreeMap<String, String>,
    inputs: &PreparedRuntimeLaunchInputs,
) -> Result<PreparedRuntimeLaunch, DispatchError> {
    let contract = &runtime.yaml.launch_contract;
    let mut result = match &contract.preparation {
        LaunchPreparationDecl::None => ryeos_handler_protocol::LaunchPrepareSuccess {
            runtime_data: BTreeMap::new(),
            required_secrets: Vec::new(),
            runtime_facts: BTreeMap::new(),
            execution_dependencies: BTreeMap::new(),
            content_dependencies: BTreeMap::new(),
            environment_contributions: BTreeMap::new(),
            financial_authority: ryeos_handler_protocol::FinancialAuthorityResultWire::None,
            external_effect_authority:
                ryeos_handler_protocol::ExternalEffectAuthorityResultWire::None,
        },
        LaunchPreparationDecl::Handler { config, .. } => {
            let handler_request = LaunchPrepareRequest {
                handler_config: config.clone(),
                primary: inputs.primary.clone(),
                ref_bindings: inputs.binding_wires.clone(),
                config_inputs: inputs.config_inputs.clone(),
            };
            match engine
                .launch_preparers
                .prepare(&runtime.canonical_ref, handler_request)
                .map_err(map_launch_preparer_host_error)?
            {
                LaunchPrepareResponse::Success { result } => result,
                LaunchPrepareResponse::Error { error } => {
                    return Err(handler_preparation_error(error, ref_bindings));
                }
            }
        }
    };

    validate_result(contract, ref_bindings, &inputs.config_inputs, &mut result)?;
    let workload_client_request = result
        .runtime_facts
        .get(ryeos_runtime::workload_client::WORKLOAD_CLIENT_REQUEST_FACT)
        .cloned()
        .map(
            serde_json::from_value::<ryeos_runtime::workload_client::WorkloadClientRequestContract>,
        )
        .transpose()
        .map_err(|error| {
            preparation_error(
                "workload_client_request_invalid",
                error.to_string(),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
    if let Some(request) = &workload_client_request {
        request.validate().map_err(|error| {
            preparation_error(
                "workload_client_request_invalid",
                format!("{error:#}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
    }
    ryeos_runtime::workload_client::admitted_execution_product_selections(
        &inputs.product_selections,
        workload_client_request.as_ref(),
    )
    .map_err(|error| {
        preparation_error(
            "workload_execution_product_selection_invalid",
            format!("{error:#}"),
            LaunchPrepareErrorClass::Caller,
        )
    })?;
    let execution_dependencies =
        resolve_execution_dependencies(engine, contract, inputs, result.execution_dependencies)?;
    let content_dependencies = resolve_content_dependencies(
        engine,
        contract,
        inputs,
        &execution_dependencies,
        result.content_dependencies,
    )?;
    let environment_contributions = resolve_environment_contributions(
        contract,
        &execution_dependencies,
        &content_dependencies,
        result.environment_contributions,
    )?;
    let config_contributors = collect_config_contributors(&inputs.config_inputs);
    let financial_authority = validate_financial_authority(contract, result.financial_authority)?;
    let external_effect_authority =
        validate_external_effect_authority(contract, result.external_effect_authority)?;
    let primary_ref = CanonicalRef::parse(&inputs.primary.canonical_ref)
        .map_err(|error| DispatchError::Internal(error.into()))?;
    let execution = engine
        .kinds
        .get(&primary_ref.kind)
        .and_then(|kind| kind.execution.as_ref())
        .ok_or_else(|| {
            preparation_error(
                "missing_execution_contract",
                "managed subject has no registered execution contract",
                LaunchPrepareErrorClass::Configuration,
            )
        })?;
    let target_requirement = execution
        .project_target_requirement(&inputs.primary.composed.composed)
        .map_err(|error| DispatchError::Internal(error.into()))?;
    let resource_authority_ceiling = execution
        .project_resource_authority_ceiling(&inputs.primary.composed.composed)
        .map_err(|error| DispatchError::Internal(error.into()))?;
    engine
        .admit_execution_target(target_requirement.as_ref(), resource_authority_ceiling)
        .map_err(|error| DispatchError::Internal(error.into()))?;
    Ok(PreparedRuntimeLaunch {
        project_result_requirement: project_result_requirement_for_bindings(
            &contract.ref_bindings,
            inputs.binding_records.keys(),
        )?,
        filesystem_authority_ceiling: execution
            .project_filesystem_authority_ceiling(&inputs.primary.composed.composed)
            .map_err(|error| DispatchError::Internal(error.into()))?,
        network_authority_ceiling: execution
            .project_network_authority_ceiling(&inputs.primary.composed.composed)
            .map_err(|error| DispatchError::Internal(error.into()))?,
        target_requirement,
        resource_authority_ceiling,
        runtime_data: result.runtime_data,
        required_secrets: result
            .required_secrets
            .into_iter()
            .map(|requirement| PreparedSecret {
                name: requirement.name,
                origin: requirement.origin,
            })
            .collect(),
        runtime_facts: result.runtime_facts,
        binding_records: inputs.binding_records.clone(),
        execution_dependencies,
        content_dependencies,
        evidence_attachments: Vec::new(),
        environment_contributions,
        admitted_sessions: BTreeMap::new(),
        config_contributors,
        financial_authority,
        external_effect_authority,
    })
}

fn resolve_environment_contributions(
    contract: &ryeos_engine::runtime_registry::LaunchContractDecl,
    execution_dependencies: &BTreeMap<String, PreparedExecutionDependency>,
    content_dependencies: &BTreeMap<String, PreparedContentDependency>,
    requests: BTreeMap<String, ryeos_handler_protocol::LaunchEnvironmentContributionRequestWire>,
) -> Result<BTreeMap<String, PreparedEnvironmentContribution>, DispatchError> {
    let policy = &contract.environment_contributions;
    if requests.len() > usize::from(policy.max_contributions) {
        return Err(preparation_error(
            "environment_contribution_limit_exceeded",
            "launch preparation exceeded its signed environment-contribution ceiling",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    let mut aggregate_bytes = 0usize;
    let mut variables_by_target: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut delivered_secret_names: BTreeSet<String> = BTreeSet::new();
    let mut prepared = BTreeMap::new();
    for (name, request) in requests {
        if !valid_ref_binding_name(&name) {
            return Err(preparation_error(
                "environment_contribution_name_invalid",
                format!("environment contribution `{name}` has a noncanonical name"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        if request.targets.len() > usize::from(policy.max_targets_per_contribution)
            || request.variables.is_empty()
            || request.variables.len() > usize::from(policy.max_variables_per_contribution)
        {
            return Err(preparation_error(
                "environment_contribution_limit_exceeded",
                format!("environment contribution `{name}` exceeds its signed shape"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        let contribution = PreparedEnvironmentContribution {
            targets: request.targets,
            variables: request.variables,
        };
        contribution.validate().map_err(|error| {
            preparation_error(
                "environment_contribution_invalid",
                format!("environment contribution `{name}` is invalid: {error:#}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        for target in &contribution.targets {
            if !execution_dependencies.contains_key(target) {
                return Err(preparation_error(
                    "environment_contribution_target_invalid",
                    format!("environment contribution `{name}` names absent target `{target}`"),
                    LaunchPrepareErrorClass::Internal,
                ));
            }
            let names = variables_by_target.entry(target.clone()).or_default();
            for variable in contribution.variables.keys() {
                if !names.insert(variable.clone()) {
                    return Err(preparation_error(
                        "environment_contribution_variable_conflict",
                        format!(
                            "target `{target}` receives duplicate environment variable `{variable}`"
                        ),
                        LaunchPrepareErrorClass::Internal,
                    ));
                }
            }
        }
        for value in contribution.variables.values() {
            if let ryeos_handler_protocol::LaunchEnvironmentValueWire::DeliveredSecret {
                name: secret_name,
            } = value
            {
                delivered_secret_names.insert(secret_name.clone());
                if delivered_secret_names.len() > usize::from(policy.max_delivered_secrets) {
                    return Err(preparation_error(
                        "environment_contribution_delivered_secret_limit_exceeded",
                        "launch preparation exceeded its signed delivered-secret ceiling",
                        LaunchPrepareErrorClass::Internal,
                    ));
                }
                continue;
            }
            let ryeos_handler_protocol::LaunchEnvironmentValueWire::ContentPath {
                content_dependency,
                ..
            } = value
            else {
                continue;
            };
            let dependency = content_dependencies.get(content_dependency).ok_or_else(|| {
                preparation_error(
                    "environment_contribution_content_invalid",
                    format!("environment contribution `{name}` names absent content dependency `{content_dependency}`"),
                    LaunchPrepareErrorClass::Internal,
                )
            })?;
            if contribution
                .targets
                .iter()
                .any(|target| dependency.targets.binary_search(target).is_err())
            {
                return Err(preparation_error(
                    "environment_contribution_content_target_invalid",
                    format!(
                        "content dependency `{content_dependency}` does not authorize every target of environment contribution `{name}`"
                    ),
                    LaunchPrepareErrorClass::Internal,
                ));
            }
        }
        aggregate_bytes = aggregate_bytes
            .checked_add(
                serde_json::to_vec(&contribution)
                    .map_err(|error| {
                        preparation_error(
                            "environment_contribution_serialize_failed",
                            error.to_string(),
                            LaunchPrepareErrorClass::Internal,
                        )
                    })?
                    .len(),
            )
            .ok_or_else(|| {
                preparation_error(
                    "environment_contribution_size_exceeded",
                    "environment contribution size overflow",
                    LaunchPrepareErrorClass::Internal,
                )
            })?;
        if aggregate_bytes > MAX_ENVIRONMENT_CONTRIBUTION_BYTES {
            return Err(preparation_error(
                "environment_contribution_size_exceeded",
                format!(
                    "environment contributions exceed the daemon limit of {MAX_ENVIRONMENT_CONTRIBUTION_BYTES} bytes"
                ),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        prepared.insert(name, contribution);
    }
    Ok(prepared)
}

fn resolve_execution_dependencies(
    engine: &ryeos_engine::engine::Engine,
    contract: &ryeos_engine::runtime_registry::LaunchContractDecl,
    inputs: &PreparedRuntimeLaunchInputs,
    requests: BTreeMap<String, ryeos_handler_protocol::LaunchExecutionDependencyRequestWire>,
) -> Result<BTreeMap<String, PreparedExecutionDependency>, DispatchError> {
    let policy = &contract.execution_dependencies;
    if requests.len() > usize::from(policy.max_dependencies) {
        return Err(preparation_error(
            "execution_dependency_limit_exceeded",
            format!(
                "launch preparer requested {} execution dependencies, exceeding the signed maximum {}",
                requests.len(),
                policy.max_dependencies
            ),
            LaunchPrepareErrorClass::Internal,
        ));
    }
    let mut resolved = BTreeMap::new();
    let mut unused_product_selections =
        execution_dependency_product_selections(&inputs.product_selections);
    let mut aggregate_bytes = 0usize;
    for (name, request) in requests {
        if name.is_empty()
            || name.len() > MAX_REF_BINDING_NAME_BYTES
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(preparation_error(
                "execution_dependency_name_invalid",
                format!("execution dependency name `{name}` is not a bounded identifier"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&request.item_ref)
            .map_err(|error| {
                preparation_error(
                    "execution_dependency_ref_invalid",
                    format!("execution dependency `{name}` has an invalid item ref: {error}"),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        if canonical.to_string() != request.item_ref || canonical.suffix.is_some() {
            return Err(preparation_error(
                "execution_dependency_ref_invalid",
                format!("execution dependency `{name}` must use an unsuffixed canonical item ref"),
                LaunchPrepareErrorClass::Configuration,
            ));
        }
        if !policy
            .allowed_kinds
            .iter()
            .any(|kind| kind == &canonical.kind)
        {
            return Err(preparation_error(
                "execution_dependency_kind_denied",
                format!(
                    "execution dependency `{name}` kind `{}` is outside the signed allow-list",
                    canonical.kind
                ),
                LaunchPrepareErrorClass::Configuration,
            ));
        }
        // Execution dependencies are currently constrained by the signed
        // runtime contract validator to exact trusted-bundle subjects. Resolve
        // them projectlessly as well: a project overlay must not influence the
        // executable chain of a bundle worker merely because a project item
        // selected it.
        let project_root = None;
        let project_context = ryeos_engine::contracts::ProjectContext::None;
        let plan_context = ryeos_engine::contracts::PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            requested_by: inputs.principal.clone(),
            project_context,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            current_site_id: "launch-preparation".to_owned(),
            origin_site_id: "launch-preparation".to_owned(),
            execution_hints: Default::default(),
            scheduled_fire: None,
            validate_only: true,
        };
        let resolved_subject = engine.resolve(&plan_context, &canonical).map_err(|error| {
            preparation_error(
                "execution_dependency_resolution_failed",
                format!("execution dependency `{name}` failed root resolution: {error}"),
                LaunchPrepareErrorClass::Configuration,
            )
        })?;
        let verified_subject = engine
            .verify(&plan_context, resolved_subject)
            .map_err(|error| {
                preparation_error(
                    "execution_dependency_verification_failed",
                    format!("execution dependency `{name}` failed root verification: {error}"),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let resolution = engine
            .effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
                logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
                item_ref: canonical.clone(),
                expected_kind: None,
                project_root,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            })
            .map_err(|error| {
                preparation_error(
                    "execution_dependency_resolution_failed",
                    format!("execution dependency `{name}` failed resolution: {error}"),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let space = match resolution.root.source_space {
            ryeos_engine::contracts::ItemSpace::Bundle => {
                ryeos_engine::runtime_registry::LaunchItemSpace::Bundle
            }
            ryeos_engine::contracts::ItemSpace::Project => {
                ryeos_engine::runtime_registry::LaunchItemSpace::Project
            }
            ryeos_engine::contracts::ItemSpace::Node => {
                ryeos_engine::runtime_registry::LaunchItemSpace::Node
            }
        };
        if !policy.allowed_spaces.contains(&space)
            || !policy
                .allowed_trust
                .contains(&resolution.effective_trust_class)
        {
            return Err(preparation_error(
                "execution_dependency_authority_denied",
                format!(
                    "execution dependency `{name}` resolved under source/trust authority outside the signed allow-list"
                ),
                LaunchPrepareErrorClass::Configuration,
            ));
        }
        if verified_subject.resolved.raw_content_digest != resolution.root.raw_content_digest
            || verified_subject.resolved.content_hash != resolution.root.source_content_digest
            || verified_subject.resolved.source_space != resolution.root.source_space
            || verified_subject.resolved.canonical_ref.to_string() != resolution.root.resolved_ref
        {
            return Err(preparation_error(
                "execution_dependency_resolution_diverged",
                format!(
                    "execution dependency `{name}` verified root differs from its composed resolution"
                ),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        let subject = PreparedExecutionDependencySubject {
            source_path: verified_subject.resolved.source_path.clone(),
            source_space: verified_subject.resolved.source_space,
            source_root: verified_subject.resolved.source_root.clone(),
            resolved_from: verified_subject.resolved.resolved_from.clone(),
            materialized_project_root: verified_subject.resolved.materialized_project_root.clone(),
            subject_resolution_authority: verified_subject
                .resolved
                .subject_resolution_authority
                .clone(),
            raw_content_digest: verified_subject.resolved.raw_content_digest.clone(),
            content_hash: verified_subject.resolved.content_hash.clone(),
            signature_header: verified_subject.resolved.signature_header.clone(),
            source_format: verified_subject.resolved.source_format.clone(),
            metadata: verified_subject.resolved.metadata.clone(),
            signer: verified_subject.signer.clone(),
            trust_class: verified_subject.trust_class,
        };
        let product_selections = unused_product_selections.remove(&name).unwrap_or_default();
        let declarer =
            ryeos_engine::external_content::declaring_authority(&resolution).map_err(|error| {
                preparation_error(
                    "execution_dependency_authority_invalid",
                    format!(
                        "execution dependency `{name}` has invalid declaring authority: {error:#}"
                    ),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let authored_slots = ryeos_engine::external_content::authored_external_content_shape(
            &resolution.composed.composed,
            engine
                .kinds
                .get(&canonical.kind)
                .and_then(|kind| kind.external_content_contract()),
            declarer,
        )
        .map_err(|error| {
            preparation_error(
                "execution_dependency_declaration_invalid",
                format!(
                    "execution dependency `{name}` authored content shape is invalid: {error:#}"
                ),
                LaunchPrepareErrorClass::Configuration,
            )
        })?
        .map(|shape| shape.product_slots)
        .unwrap_or_default();
        // Absence remains admissible through structural launch preparation:
        // executable dependency admission owns the authoritative required-slot
        // refusal. Once the caller targets this dependency, however, it must
        // cover the signed slot inventory exactly.
        if !product_selections.is_empty() {
            match_product_selections_to_authored_slots(
                &name,
                &authored_slots,
                &product_selections,
            )?;
        }
        let dependency = PreparedExecutionDependency {
            canonical_ref: resolution.root.resolved_ref.clone(),
            resolution,
            product_selections,
            subject,
        };
        dependency.validate().map_err(|error| {
            preparation_error(
                "execution_dependency_capture_invalid",
                format!("execution dependency `{name}` capture is invalid: {error:#}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        let bytes = serde_json::to_vec(&dependency)
            .map_err(|error| {
                preparation_error(
                    "execution_dependency_serialize_failed",
                    error.to_string(),
                    LaunchPrepareErrorClass::Internal,
                )
            })?
            .len();
        aggregate_bytes = aggregate_bytes.checked_add(bytes).ok_or_else(|| {
            preparation_error(
                "execution_dependency_size_exceeded",
                "execution dependency size overflow",
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        if aggregate_bytes > MAX_EXECUTION_DEPENDENCY_BYTES {
            return Err(preparation_error(
                "execution_dependency_size_exceeded",
                format!(
                    "execution dependencies exceed the daemon limit of {MAX_EXECUTION_DEPENDENCY_BYTES} bytes"
                ),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        resolved.insert(name, dependency);
    }
    if let Some((binding, _)) = unused_product_selections.into_iter().next() {
        return Err(preparation_error_with_binding(
            "product_selection_unused",
            format!(
                "product selector for execution dependency `{binding}` was not requested by the launch preparer"
            ),
            LaunchPrepareErrorClass::Caller,
            Some(binding),
        ));
    }
    Ok(resolved)
}

fn intersect_content_policy(
    outer: &ryeos_engine::runtime_registry::LaunchContentExternalPolicy,
    source: &ryeos_engine::kind_registry::KindExternalContentDecl,
) -> anyhow::Result<ryeos_engine::runtime_registry::LaunchContentExternalPolicy> {
    let allowed_mount_roots = outer
        .allowed_mount_roots
        .iter()
        .copied()
        .filter(|root| source.allowed_mount_roots.contains(root))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let max_declarations = usize::from(outer.max_declarations).min(source.max_declarations) as u16;
    if allowed_mount_roots.is_empty() || max_declarations == 0 {
        anyhow::bail!("source kind and runtime have no shared external-content grant");
    }
    let large_content_max_total_bytes =
        match (outer.large_content_max_total_bytes, &source.large_content) {
            (Some(outer), Some(source)) => Some(
                outer.min(
                    source
                        .max_total_bytes
                        .unwrap_or(ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES),
                ),
            ),
            _ => None,
        };
    Ok(
        ryeos_engine::runtime_registry::LaunchContentExternalPolicy {
            allowed_mount_roots,
            max_declarations,
            large_content_max_total_bytes,
        },
    )
}

fn resolve_content_dependencies(
    engine: &ryeos_engine::engine::Engine,
    contract: &ryeos_engine::runtime_registry::LaunchContractDecl,
    inputs: &PreparedRuntimeLaunchInputs,
    execution_dependencies: &BTreeMap<String, PreparedExecutionDependency>,
    requests: BTreeMap<String, ryeos_handler_protocol::LaunchContentDependencyRequestWire>,
) -> Result<BTreeMap<String, PreparedContentDependency>, DispatchError> {
    let policy = &contract.content_dependencies;
    if requests.len() > usize::from(policy.max_dependencies) {
        return Err(preparation_error(
            "content_dependency_limit_exceeded",
            format!(
                "launch preparer requested {} content dependencies, exceeding the signed maximum {}",
                requests.len(),
                policy.max_dependencies
            ),
            LaunchPrepareErrorClass::Internal,
        ));
    }
    let external_policy = policy.external_content.as_ref();
    let mut prepared = BTreeMap::new();
    let mut unused_product_selections =
        content_dependency_product_selections(&inputs.product_selections);
    let mut aggregate_bytes = 0usize;
    for (name, request) in requests {
        if !valid_ref_binding_name(&name)
            || name != request.binding
            || !policy.allowed_bindings.contains(&request.binding)
        {
            return Err(preparation_error(
                "content_dependency_binding_denied",
                format!("content dependency `{name}` is not an admitted ref binding"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        let resolution = inputs
            .binding_resolutions
            .get(&request.binding)
            .ok_or_else(|| {
                preparation_error(
                    "content_dependency_binding_missing",
                    format!("content dependency `{name}` selected an absent resolved binding"),
                    LaunchPrepareErrorClass::Internal,
                )
            })?;
        let binding_record = &inputs.binding_records[&request.binding];
        if binding_record.canonical_ref != resolution.root.resolved_ref
            || binding_record.resolution != resolution.as_launched_digest()
        {
            return Err(preparation_error(
                "content_dependency_binding_diverged",
                format!("content dependency `{name}` differs from its bound authority"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        if request.targets.is_empty()
            || request.targets.len() > usize::from(policy.max_targets_per_dependency)
            || request.targets.windows(2).any(|pair| pair[0] >= pair[1])
            || request
                .targets
                .iter()
                .any(|target| !execution_dependencies.contains_key(target))
        {
            return Err(preparation_error(
                "content_dependency_target_invalid",
                format!("content dependency `{name}` has an invalid target set"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        if request.executable_search.len() > usize::from(policy.max_executable_search_entries) {
            return Err(preparation_error(
                "content_dependency_search_limit_exceeded",
                format!("content dependency `{name}` exceeds its executable-search ceiling"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        let external_policy = external_policy.ok_or_else(|| {
            preparation_error(
                "content_dependency_policy_missing",
                "content dependency was produced under a disabled external-content policy",
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        let source_ref = CanonicalRef::parse(&resolution.root.resolved_ref)
            .map_err(|error| DispatchError::Internal(error.into()))?;
        let source_contract = engine
            .kinds
            .get(&source_ref.kind)
            .and_then(|kind| kind.external_content_contract())
            .ok_or_else(|| {
                preparation_error(
                    "content_dependency_kind_contract_missing",
                    format!("content dependency `{name}` kind has no external-content contract"),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let external_policy =
            intersect_content_policy(external_policy, source_contract).map_err(|error| {
                preparation_error(
                    "content_dependency_kind_contract_denied",
                    format!("{error:#}"),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let synthetic_contract = external_policy.declaration_contract();
        let declarer =
            ryeos_engine::external_content::declaring_authority(resolution).map_err(|error| {
                preparation_error(
                    "content_dependency_authority_invalid",
                    format!(
                        "content dependency `{name}` has invalid declaring authority: {error:#}"
                    ),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let authored_shape = ryeos_engine::external_content::authored_external_content_shape(
            &resolution.composed.composed,
            Some(&synthetic_contract),
            declarer,
        )
        .map_err(|error| {
            preparation_error(
                "content_dependency_declaration_invalid",
                format!("content dependency `{name}` authored shape is invalid: {error:#}"),
                LaunchPrepareErrorClass::Configuration,
            )
        })?
        .ok_or_else(|| {
            preparation_error(
                "content_dependency_declaration_missing",
                format!(
                    "content dependency `{name}` has no external_content declaration or product slot"
                ),
                LaunchPrepareErrorClass::Configuration,
            )
        })?;
        let product_selections = unused_product_selections
            .remove(&request.binding)
            .unwrap_or_default();
        match_product_selections_to_authored_slots(
            &request.binding,
            &authored_shape.product_slots,
            &product_selections,
        )?;
        if authored_shape
            .literal_declarations
            .iter()
            .any(|declaration| {
                declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
                    || declaration.locator.is_some()
                    || declaration.digest.is_none()
            })
        {
            return Err(preparation_error(
                "content_dependency_declaration_nonportable",
                format!(
                    "content dependency `{name}` literal content must be locator-free and pinned"
                ),
                LaunchPrepareErrorClass::Configuration,
            ));
        }
        if authored_shape.literal_declarations.is_empty() && product_selections.is_empty() {
            return Err(preparation_error(
                "content_dependency_declaration_nonportable",
                format!(
                    "content dependency `{name}` must use at least one locator-free pinned declaration"
                ),
                LaunchPrepareErrorClass::Configuration,
            ));
        }
        let target_content_contracts = request
            .targets
            .iter()
            .map(|target| {
                let subject = execution_dependencies[target].captured_verified_subject()?;
                let contract = engine
                    .kinds
                    .get(&subject.resolved.kind)
                    .and_then(|kind| kind.external_content_contract())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "content target `{target}` kind has no external-content contract"
                        )
                    })?;
                Ok((target.clone(), contract.clone()))
            })
            .collect::<anyhow::Result<BTreeMap<_, _>>>()
            .map_err(|error| {
                preparation_error(
                    "content_dependency_target_contract_missing",
                    format!("{error:#}"),
                    LaunchPrepareErrorClass::Configuration,
                )
            })?;
        let dependency = PreparedContentDependency {
            binding: request.binding,
            canonical_ref: resolution.root.resolved_ref.clone(),
            resolution: ryeos_engine::resolution::RetainedResolutionOutput::capture(resolution),
            product_selections,
            targets: request.targets,
            executable_search: request.executable_search,
            external_content_policy: external_policy,
            target_content_contracts,
        };
        dependency.validate().map_err(|error| {
            preparation_error(
                "content_dependency_capture_invalid",
                format!("content dependency `{name}` capture is invalid: {error:#}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        aggregate_bytes = aggregate_bytes
            .checked_add(
                serde_json::to_vec(&dependency)
                    .map_err(|error| {
                        preparation_error(
                            "content_dependency_serialize_failed",
                            error.to_string(),
                            LaunchPrepareErrorClass::Internal,
                        )
                    })?
                    .len(),
            )
            .ok_or_else(|| {
                preparation_error(
                    "content_dependency_size_exceeded",
                    "content dependency size overflow",
                    LaunchPrepareErrorClass::Internal,
                )
            })?;
        if aggregate_bytes > MAX_CONTENT_DEPENDENCY_BYTES {
            return Err(preparation_error(
                "content_dependency_size_exceeded",
                format!(
                    "content dependencies exceed the daemon limit of {MAX_CONTENT_DEPENDENCY_BYTES} bytes"
                ),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        prepared.insert(name, dependency);
    }
    if let Some((binding, _)) = unused_product_selections.into_iter().next() {
        return Err(preparation_error_with_binding(
            "product_selection_unused",
            format!(
                "product selector for binding `{binding}` was not requested by the launch preparer"
            ),
            LaunchPrepareErrorClass::Caller,
            Some(binding),
        ));
    }
    Ok(prepared)
}

fn content_dependency_product_selections(
    inputs: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
) -> BTreeMap<String, Vec<ryeos_state::external_content::products::composition::ProductSelection>> {
    use ryeos_state::external_content::products::composition::ProductSelectionTarget;

    let mut grouped = BTreeMap::<String, Vec<_>>::new();
    for input in inputs {
        if let ProductSelectionTarget::ContentDependency { binding } = &input.target {
            grouped
                .entry(binding.clone())
                .or_default()
                .push(input.selection.clone());
        }
    }
    grouped
}

fn execution_dependency_product_selections(
    inputs: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
) -> BTreeMap<String, Vec<ryeos_state::external_content::products::composition::ProductSelection>> {
    use ryeos_state::external_content::products::composition::ProductSelectionTarget;

    let mut grouped = BTreeMap::<String, Vec<_>>::new();
    for input in inputs {
        if let ProductSelectionTarget::ExecutionDependency { binding } = &input.target {
            grouped
                .entry(binding.clone())
                .or_default()
                .push(input.selection.clone());
        }
    }
    grouped
}

fn match_product_selections_to_authored_slots(
    binding: &str,
    slots: &[ryeos_state::external_content::products::composition::ExternalProductSlotDeclaration],
    selections: &[ryeos_state::external_content::products::composition::ProductSelection],
) -> Result<(), DispatchError> {
    if slots.is_empty() && selections.is_empty() {
        return Ok(());
    }
    if slots.is_empty() {
        return Err(preparation_error_with_binding(
            "product_selection_literal_dependency",
            format!("product selector for binding `{binding}` targets a literal-only dependency"),
            LaunchPrepareErrorClass::Caller,
            Some(binding.to_owned()),
        ));
    }
    if selections.is_empty() {
        return Err(preparation_error_with_binding(
            "product_selection_required",
            format!(
                "content dependency binding `{binding}` has signed product slots but no invocation selectors"
            ),
            LaunchPrepareErrorClass::Caller,
            Some(binding.to_owned()),
        ));
    }
    let slot_ids = slots
        .iter()
        .map(|slot| slot.id.as_str())
        .collect::<BTreeSet<_>>();
    let selection_ids = selections
        .iter()
        .map(|selection| selection.declaration_id.as_str())
        .collect::<BTreeSet<_>>();
    if slot_ids != selection_ids || slots.len() != selections.len() {
        return Err(preparation_error_with_binding(
            "product_selection_slot_mismatch",
            format!(
                "product selectors do not exactly cover signed product slots for binding `{binding}`"
            ),
            LaunchPrepareErrorClass::Caller,
            Some(binding.to_owned()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod product_selection_preparation_tests {
    use super::*;
    use ryeos_state::external_content::products::composition::{
        ExternalProductSlotDeclaration, ProductSelection, ProductSelectionInput,
        ProductSelectionTarget,
    };

    fn slot(id: &str) -> ExternalProductSlotDeclaration {
        ExternalProductSlotDeclaration {
            id: id.to_owned(),
            relationship_ref: "config:test/relationship".to_owned(),
            relationship: "allowed".to_owned(),
            kind: ryeos_state::objects::ExternalContentKind::Tree,
            mount_root: ryeos_state::objects::ExternalContentMountRoot::ExecutionRuntime,
            mount: "runtime".to_owned(),
        }
    }

    fn selection(id: &str) -> ProductSelection {
        ProductSelection {
            declaration_id: id.to_owned(),
            witness_hash: "a".repeat(64),
            witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            qualification_hash: None,
            remote_testimony: None,
        }
    }

    fn failure_code(result: Result<(), DispatchError>) -> String {
        let Err(DispatchError::LaunchPreparationFailed { code, .. }) = result else {
            panic!("selection mismatch must be a typed launch-preparation failure");
        };
        code
    }

    #[test]
    fn literal_and_slot_selection_contract_is_closed() {
        assert!(match_product_selections_to_authored_slots("environment", &[], &[]).is_ok());
        assert_eq!(
            failure_code(match_product_selections_to_authored_slots(
                "environment",
                &[],
                &[selection("runtime")],
            )),
            "product_selection_literal_dependency"
        );
        assert_eq!(
            failure_code(match_product_selections_to_authored_slots(
                "environment",
                &[slot("runtime")],
                &[],
            )),
            "product_selection_required"
        );
        assert_eq!(
            failure_code(match_product_selections_to_authored_slots(
                "environment",
                &[slot("runtime")],
                &[selection("other")],
            )),
            "product_selection_slot_mismatch"
        );
        assert!(
            match_product_selections_to_authored_slots(
                "environment",
                &[slot("runtime")],
                &[selection("runtime")],
            )
            .is_ok()
        );
        assert!(
            match_product_selections_to_authored_slots(
                "environment",
                &[slot("one"), slot("two")],
                &[selection("one"), selection("two")],
            )
            .is_ok()
        );
        assert_eq!(
            failure_code(match_product_selections_to_authored_slots(
                "environment",
                &[slot("one"), slot("two")],
                &[selection("one")],
            )),
            "product_selection_slot_mismatch"
        );
    }

    #[test]
    fn selectors_are_grouped_by_typed_dependency_without_consuming_root() {
        let inputs = vec![
            ProductSelectionInput {
                target: ProductSelectionTarget::Root {},
                selection: selection("subject"),
            },
            ProductSelectionInput {
                target: ProductSelectionTarget::ContentDependency {
                    binding: "environment".to_owned(),
                },
                selection: selection("runtime"),
            },
            ProductSelectionInput {
                target: ProductSelectionTarget::ContentDependency {
                    binding: "environment".to_owned(),
                },
                selection: selection("support"),
            },
        ];
        let grouped = content_dependency_product_selections(&inputs);
        assert_eq!(grouped.len(), 1);
        assert_eq!(
            grouped["environment"]
                .iter()
                .map(|selection| selection.declaration_id.as_str())
                .collect::<Vec<_>>(),
            ["runtime", "support"]
        );
    }
}

#[cfg(test)]
mod content_contract_tests {
    use super::*;
    use ryeos_engine::external_content::ExternalContentMountRoot::{ExecutionRuntime, Project};
    use ryeos_engine::kind_registry::{KindExternalContentDecl, KindLargeContentGrant};
    use ryeos_engine::runtime_registry::LaunchContentExternalPolicy;

    #[test]
    fn prepared_content_policy_intersects_source_and_runtime_without_creating_grants() {
        let outer = LaunchContentExternalPolicy {
            allowed_mount_roots: vec![ExecutionRuntime, Project],
            max_declarations: 8,
            large_content_max_total_bytes: Some(100),
        };
        let mut source = KindExternalContentDecl {
            realization_derived: "effective_external_realizations".into(),
            allowed_roots: vec![],
            allowed_mount_roots: vec![Project],
            max_declarations: 2,
            large_content: None,
        };
        let bounded = intersect_content_policy(&outer, &source).unwrap();
        assert_eq!(bounded.allowed_mount_roots, [Project]);
        assert_eq!(bounded.max_declarations, 2);
        assert_eq!(bounded.large_content_max_total_bytes, None);
        source.large_content = Some(KindLargeContentGrant {
            max_total_bytes: None,
        });
        assert_eq!(
            intersect_content_policy(&outer, &source)
                .unwrap()
                .large_content_max_total_bytes,
            Some(100)
        );
        source.large_content = Some(KindLargeContentGrant {
            max_total_bytes: Some(50),
        });
        assert_eq!(
            intersect_content_policy(&outer, &source)
                .unwrap()
                .large_content_max_total_bytes,
            Some(50)
        );
        source.allowed_mount_roots = vec![ExecutionRuntime, Project];
        assert_eq!(
            intersect_content_policy(&outer, &source)
                .unwrap()
                .allowed_mount_roots,
            [Project, ExecutionRuntime]
        );
        source.allowed_mount_roots.clear();
        assert!(intersect_content_policy(&outer, &source).is_err());
    }
}

#[cfg(test)]
mod ref_binding_projection_tests {
    use super::*;
    use ryeos_engine::resolution::TrustClass;
    use ryeos_engine::runtime_registry::{LaunchItemSpace, RefBindingDecl, RefBindingSource};
    use serde_json::json;

    fn declaration(required: bool, source: RefBindingSource) -> RefBindingDecl {
        RefBindingDecl {
            required,
            source,
            project_result_requirement: ProjectResultRequirement::None,
            allowed_kinds: vec!["config".to_owned()],
            allowed_spaces: vec![LaunchItemSpace::Bundle, LaunchItemSpace::Project],
            allowed_trust: vec![TrustClass::TrustedBundle, TrustClass::TrustedProject],
            continuation_rebind: ryeos_engine::runtime_registry::ContinuationRebind::Never,
        }
    }

    fn code(result: Result<BTreeMap<String, String>, DispatchError>) -> String {
        let Err(DispatchError::LaunchPreparationFailed { code, .. }) = result else {
            panic!("projection must fail with a launch-preparation diagnostic");
        };
        code
    }

    #[test]
    fn project_result_requirement_activates_only_for_present_resolved_bindings() {
        let mut needs_result = declaration(false, RefBindingSource::Caller);
        needs_result.project_result_requirement = ProjectResultRequirement::RetainedGeneration;
        let declarations = BTreeMap::from([
            ("optional".to_owned(), needs_result),
            (
                "ordinary".to_owned(),
                declaration(false, RefBindingSource::Caller),
            ),
        ]);
        for (names, expected) in [
            (vec![], ProjectResultRequirement::None),
            (vec!["ordinary"], ProjectResultRequirement::None),
            (
                vec!["optional"],
                ProjectResultRequirement::RetainedGeneration,
            ),
            (
                vec!["ordinary", "optional"],
                ProjectResultRequirement::RetainedGeneration,
            ),
        ] {
            let names: Vec<_> = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                project_result_requirement_for_bindings(&declarations, &names).unwrap(),
                expected
            );
        }
        assert!(
            project_result_requirement_for_bindings(&declarations, &["unknown".to_owned()])
                .is_err()
        );
        let mut required = declarations;
        required.get_mut("optional").unwrap().required = true;
        assert!(project_result_requirement_for_bindings(&required, std::iter::empty()).is_err());
    }

    #[test]
    fn project_result_requirement_revalidation_rejects_cached_or_retained_contradictions() {
        // Shape-only unit fixture for the shared requirement check, not proof
        // of real launch admission, descriptor trust or retained realization.
        let runtime = VerifiedRuntime {
            canonical_ref: CanonicalRef::parse("runtime:test/graph").unwrap(),
            raw_content_digest: "a".repeat(64),
            signer_fingerprint: "b".repeat(64),
            yaml: serde_yaml::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/graph/.ryeos/runtimes/graph-runtime.yaml",
            )))
            .unwrap(),
            trust_class: TrustClass::TrustedBundle,
            bundle_root: Default::default(),
            descriptor_path: Default::default(),
        };
        let mut prepared = PreparedRuntimeLaunch {
            project_result_requirement: ProjectResultRequirement::RetainedGeneration,
            filesystem_authority_ceiling:
                ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            network_authority_ceiling:
                ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
            target_requirement: None,
            resource_authority_ceiling:
                ryeos_engine::contracts::ExecutionResourceAuthorityCeiling::NodePolicy,
            runtime_data: BTreeMap::new(),
            required_secrets: Vec::new(),
            runtime_facts: BTreeMap::new(),
            binding_records: BTreeMap::from([(
                "product_recipe".to_owned(),
                RefBindingLaunchRecord {
                    canonical_ref: "config:test/recipe".to_owned(),
                    source_space: ItemSpace::Project,
                    effective_trust_class: TrustClass::TrustedProject,
                    resolution: ryeos_engine::resolution::AsLaunchedResolutionDigest {
                        root: ryeos_engine::resolution::ResolutionDigestNode {
                            requested_id: "config:test/recipe".to_owned(),
                            resolved_ref: "config:test/recipe".to_owned(),
                            source_space: ItemSpace::Project,
                            source_root: ryeos_engine::contracts::ItemSourceRoot::Search {
                                label: "fixture".to_owned(),
                            },
                            trust_class: TrustClass::TrustedProject,
                            signer_fingerprint: Some("b".repeat(64)),
                            raw_content_digest: "c".repeat(64),
                        },
                        ancestors: Vec::new(),
                        referenced_items: Vec::new(),
                        effective_trust_class: TrustClass::TrustedProject,
                        policy_facts: Default::default(),
                    },
                },
            )]),
            execution_dependencies: BTreeMap::new(),
            content_dependencies: BTreeMap::new(),
            evidence_attachments: Vec::new(),
            environment_contributions: BTreeMap::new(),
            admitted_sessions: BTreeMap::new(),
            config_contributors: Vec::new(),
            financial_authority: None,
            external_effect_authority: None,
        };
        validate_prepared_project_result_requirement(&runtime, &prepared).unwrap();
        prepared.project_result_requirement = ProjectResultRequirement::None;
        assert!(validate_prepared_project_result_requirement(&runtime, &prepared).is_err());
        prepared.project_result_requirement = ProjectResultRequirement::RetainedGeneration;
        prepared.binding_records.clear();
        assert!(validate_prepared_project_result_requirement(&runtime, &prepared).is_err());
        prepared.project_result_requirement = ProjectResultRequirement::None;
        validate_prepared_project_result_requirement(&runtime, &prepared).unwrap();
        let mut wire = serde_json::to_value(&prepared).unwrap();
        wire.as_object_mut()
            .unwrap()
            .remove("project_result_requirement");
        assert!(serde_json::from_value::<PreparedRuntimeLaunch>(wire).is_err());
    }

    #[test]
    fn project_result_requirement_uses_existing_retention_and_workspace_ownership() {
        use ryeos_state::objects::{
            EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
            PinnedTerminalPublication,
        };
        let hash = "a".repeat(64);
        for publication in [
            PinnedTerminalPublication::RetainResult,
            PinnedTerminalPublication::RetainCurrentHead {
                owner_component: format!("pid-v1-{}", "b".repeat(64)),
                project_hash: "c".repeat(64),
                expected_hash: hash.clone(),
            },
            PinnedTerminalPublication::AdvanceHead {
                head_ref: ryeos_state::project_identity::ProjectHeadKey::owned_by(
                    &format!("pid:v1:{}", "b".repeat(64)).parse().unwrap(),
                    &ryeos_state::project_identity::ProjectName::new("demo").unwrap(),
                )
                .ref_path(),
                expected_hash: hash.clone(),
            },
            PinnedTerminalPublication::Discard,
        ] {
            let retained = publication != PinnedTerminalPublication::Discard;
            let authority = ExecutionProjectAuthority::pinned(
                "local:/project".to_owned(),
                None,
                hash.clone(),
                PinnedProjectRealization::Cow {
                    terminal_publication: publication,
                },
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap();
            assert_eq!(
                project_result_requirement_satisfied_by_authority(
                    ProjectResultRequirement::RetainedGeneration,
                    &authority,
                    false,
                ),
                retained
            );
            assert!(!project_result_requirement_satisfied_by_authority(
                ProjectResultRequirement::RetainedGeneration,
                &authority,
                true,
            ));
            assert!(project_result_requirement_satisfied_by_authority(
                ProjectResultRequirement::None,
                &authority,
                true,
            ));
        }
        let read_only = ExecutionProjectAuthority::pinned(
            "local:/project".to_owned(),
            None,
            hash,
            PinnedProjectRealization::ReadOnly,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        for authority in [read_only, ExecutionProjectAuthority::PROJECTLESS] {
            assert!(!project_result_requirement_satisfied_by_authority(
                ProjectResultRequirement::RetainedGeneration,
                &authority,
                false,
            ));
        }
        let directory = tempfile::tempdir().unwrap();
        let live = ExecutionProjectAuthority::live(
            directory.path().to_path_buf(),
            "local:fixture".to_owned(),
            ryeos_state::objects::LiveProjectAccess::ReadWrite,
            ryeos_state::objects::LiveFilesystemConfinement::UnconfinedHost,
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        assert!(!project_result_requirement_satisfied_by_authority(
            ProjectResultRequirement::RetainedGeneration,
            &live,
            false,
        ));
        assert!(project_result_requirement_satisfied_by_authority(
            ProjectResultRequirement::None,
            &live,
            false,
        ));
    }

    #[test]
    fn primary_projection_handles_optional_missing_and_required_missing() {
        let optional = BTreeMap::from([(
            "recipe".to_owned(),
            declaration(
                false,
                RefBindingSource::PrimaryField {
                    path: vec!["product_recipe".to_owned()],
                },
            ),
        )]);
        assert!(
            project_effective_ref_bindings(
                &optional,
                "directive:test/primary",
                &json!({}),
                &BTreeMap::new()
            )
            .unwrap()
            .is_empty()
        );
        let mut required = optional;
        required.get_mut("recipe").unwrap().required = true;
        assert_eq!(
            code(project_effective_ref_bindings(
                &required,
                "directive:test/primary",
                &json!({}),
                &BTreeMap::new()
            )),
            "ref_binding_required"
        );
    }

    #[test]
    fn primary_projection_rejects_wrong_type_and_caller_contradiction() {
        let declarations = BTreeMap::from([(
            "recipe".to_owned(),
            declaration(
                false,
                RefBindingSource::PrimaryField {
                    path: vec!["selection".to_owned(), "recipe".to_owned()],
                },
            ),
        )]);
        assert_eq!(
            code(project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({"selection":{"recipe":42}}),
                &BTreeMap::new()
            )),
            "ref_binding_primary_field_invalid"
        );
        for primary in [
            json!({"selection":{"recipe":null}}),
            json!({"selection":42}),
        ] {
            assert_eq!(
                code(project_effective_ref_bindings(
                    &declarations,
                    "directive:test/primary",
                    &primary,
                    &BTreeMap::new()
                )),
                "ref_binding_primary_field_invalid"
            );
        }
        assert_eq!(
            code(project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({"selection":{"recipe":"config:test/one"}}),
                &BTreeMap::from([("recipe".to_owned(), "config:test/two".to_owned())])
            )),
            "ref_binding_source_contradiction"
        );
    }

    #[test]
    fn primary_projection_accepts_same_value_and_rejects_unknown_caller_binding() {
        let declarations = BTreeMap::from([(
            "recipe".to_owned(),
            declaration(
                false,
                RefBindingSource::PrimaryField {
                    path: vec!["product_recipe".to_owned()],
                },
            ),
        )]);
        let expected = "config:test/one".to_owned();
        let effective = project_effective_ref_bindings(
            &declarations,
            "directive:test/primary",
            &json!({"product_recipe":expected}),
            &BTreeMap::from([("recipe".to_owned(), expected.clone())]),
        )
        .unwrap();
        assert_eq!(effective["recipe"], expected);
        assert_eq!(
            code(project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({}),
                &BTreeMap::from([("other".to_owned(), "config:test/one".to_owned())])
            )),
            "invalid_ref_binding"
        );
    }

    #[test]
    fn caller_or_primary_ref_defaults_to_the_primary_and_explicit_wins() {
        let declarations = BTreeMap::from([(
            "model".to_owned(),
            declaration(true, RefBindingSource::CallerOrPrimaryRef),
        )]);
        assert_eq!(
            project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({}),
                &BTreeMap::new()
            )
            .unwrap(),
            BTreeMap::from([("model".to_owned(), "directive:test/primary".to_owned())])
        );
        let explicit = BTreeMap::from([("model".to_owned(), "directive:test/model".to_owned())]);
        assert_eq!(
            project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({}),
                &explicit
            )
            .unwrap(),
            explicit
        );
    }

    #[test]
    fn plain_caller_source_gets_no_primary_default() {
        let declarations = BTreeMap::from([(
            "model".to_owned(),
            declaration(true, RefBindingSource::Caller),
        )]);
        assert_eq!(
            code(project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({}),
                &BTreeMap::new()
            )),
            "ref_binding_required"
        );
    }

    #[test]
    fn caller_projection_preserves_existing_binding_semantics() {
        let declarations = BTreeMap::from([(
            "model".to_owned(),
            declaration(true, RefBindingSource::Caller),
        )]);
        let expected = BTreeMap::from([("model".to_owned(), "config:test/model".to_owned())]);
        assert_eq!(
            project_effective_ref_bindings(
                &declarations,
                "directive:test/primary",
                &json!({}),
                &expected
            )
            .unwrap(),
            expected
        );
    }
}

fn validate_external_effect_authority(
    contract: &ryeos_engine::runtime_registry::LaunchContractDecl,
    result: ryeos_handler_protocol::ExternalEffectAuthorityResultWire,
) -> Result<Option<ryeos_effect_contract::AdmittedExternalEffectAuthority>, DispatchError> {
    use ryeos_engine::runtime_registry::ExternalEffectAuthorityDecl;
    use ryeos_handler_protocol::ExternalEffectAuthorityResultWire;

    match (contract.external_effect_authority, result) {
        (ExternalEffectAuthorityDecl::None, ExternalEffectAuthorityResultWire::None) => Ok(None),
        (
            ExternalEffectAuthorityDecl::External,
            ExternalEffectAuthorityResultWire::External { authority },
        ) => {
            validate_json_value(
                "external_effect_authority",
                &authority,
                MAX_RUNTIME_FACT_BYTES,
            )?;
            let authority: ryeos_effect_contract::AdmittedExternalEffectAuthority =
                serde_json::from_value(authority).map_err(|error| {
                    preparation_error(
                        "external_effect_authority_invalid",
                        format!("external-effect authority does not decode strictly: {error}"),
                        LaunchPrepareErrorClass::Internal,
                    )
                })?;
            authority.validate().map_err(|error| {
                preparation_error(
                    "external_effect_authority_invalid",
                    format!("external-effect authority failed validation: {error}"),
                    LaunchPrepareErrorClass::Internal,
                )
            })?;
            Ok(Some(authority))
        }
        (declared, produced) => Err(preparation_error(
            "external_effect_authority_mismatch",
            format!(
                "launch contract declares external-effect authority {declared:?} but preparation produced {}",
                match produced {
                    ExternalEffectAuthorityResultWire::None => "none",
                    ExternalEffectAuthorityResultWire::External { .. } => "external",
                }
            ),
            LaunchPrepareErrorClass::Internal,
        )),
    }
}

fn prepared_launch_skeleton_key(
    request: &PrepareRuntimeLaunchRequest<'_>,
    inputs: &PreparedRuntimeLaunchInputs,
    authority: &OwnedPreparedLaunchSkeletonAuthority,
) -> Result<String, DispatchError> {
    let config_dependency_digest = inputs
        .config_dependency_proof
        .identity_digest()
        .map_err(map_launch_config_error)?;
    let execution_project_authority_identity = authority
        .execution_project_authority
        .stable_cache_identity()
        .map_err(|error| {
            preparation_error(
                "prepared_launch_project_authority_invalid",
                format!("derive stable execution project authority identity: {error:#}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
    let value = serde_json::json!({
        "schema_version": 3,
        "request_engine_generation_identity": authority.request_engine_generation_identity,
        "effective_trust_identity": authority.effective_trust_identity,
        "subject_resolution_authority": authority.subject_resolution_authority,
        "execution_project_authority": execution_project_authority_identity,
        "lifecycle_authority": authority.lifecycle_authority,
        "runtime": {
            "canonical_ref": request.runtime.canonical_ref.to_string(),
            "content_hash": &request.runtime.raw_content_digest,
            "signer_fingerprint": &request.runtime.signer_fingerprint,
            "launch_contract": &request.runtime.yaml.launch_contract,
        },
        "protocol": {
            "canonical_ref": authority.protocol.canonical_ref.to_string(),
            "content_hash": &authority.protocol.raw_content_digest,
            "signer_fingerprint": &authority.protocol.signer_fingerprint,
        },
        "executor_chain_identity": authority.executor_chain_identity,
        "primary_post_augmentation": &inputs.primary,
        "ref_bindings": &inputs.effective_ref_bindings,
        "product_selections": &inputs.product_selections,
        "resolved_binding_records": &inputs.binding_records,
        "config_inputs": &inputs.config_inputs,
        "config_dependency_digest": config_dependency_digest,
    });
    let canonical = lillux::canonical_json(&value).map_err(|error| {
        preparation_error(
            "prepared_launch_skeleton_key_invalid",
            format!("canonicalize prepared launch skeleton key: {error}"),
            LaunchPrepareErrorClass::Internal,
        )
    })?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

fn collect_config_contributors(
    inputs: &BTreeMap<String, LaunchConfigSnapshotWire>,
) -> Vec<LaunchConfigContributorWire> {
    let mut contributors = inputs
        .values()
        .flat_map(|snapshot| match snapshot {
            LaunchConfigSnapshotWire::Item { contributors, .. } => {
                contributors.iter().collect::<Vec<_>>()
            }
            LaunchConfigSnapshotWire::Catalog { entries } => entries
                .values()
                .flat_map(|entry| entry.contributors.iter())
                .collect(),
        })
        .cloned()
        .collect::<Vec<_>>();
    contributors.sort_by(|left, right| {
        (
            &left.root_label,
            &left.canonical_id,
            &left.content_digest,
            &left.signer_fingerprint,
        )
            .cmp(&(
                &right.root_label,
                &right.canonical_id,
                &right.content_digest,
                &right.signer_fingerprint,
            ))
    });
    contributors.dedup_by(|left, right| {
        left.root_label == right.root_label
            && left.canonical_id == right.canonical_id
            && left.content_digest == right.content_digest
            && left.signer_fingerprint == right.signer_fingerprint
            && left.space == right.space
            && left.trust_class == right.trust_class
    });
    contributors
}

/// Validate the declared financial-authority result and seal it: strict
/// bounded shape, strict typed decode with an internal digest check,
/// canonicalization, and hashing. No item-kind or provider-name branch —
/// only the contract-declared kind selects the decoder.
fn validate_financial_authority(
    contract: &ryeos_engine::runtime_registry::LaunchContractDecl,
    result: ryeos_handler_protocol::FinancialAuthorityResultWire,
) -> Result<Option<PreparedFinancialAuthority>, DispatchError> {
    use ryeos_engine::runtime_registry::FinancialAuthorityDecl;
    use ryeos_handler_protocol::FinancialAuthorityResultWire;

    match (contract.financial_authority, result) {
        (FinancialAuthorityDecl::None, FinancialAuthorityResultWire::None) => Ok(None),
        (
            FinancialAuthorityDecl::Accounting,
            FinancialAuthorityResultWire::Accounting { authority },
        ) => {
            validate_json_value(
                "financial_authority",
                &authority,
                MAX_FINANCIAL_AUTHORITY_BYTES,
            )?;
            let admitted =
                ryeos_accounting::admit_financial_authority(authority).map_err(|error| {
                    preparation_error(
                        "financial_authority_invalid",
                        format!("financial authority failed strict admission: {error}"),
                        LaunchPrepareErrorClass::Internal,
                    )
                })?;
            require_ledger_units(&admitted)?;
            Ok(Some(admitted))
        }
        (declared, produced) => Err(preparation_error(
            "financial_authority_mismatch",
            format!(
                "launch contract declares financial authority {declared:?} but preparation \
                 produced {}",
                match produced {
                    FinancialAuthorityResultWire::None => "none",
                    FinancialAuthorityResultWire::Accounting { .. } => "accounting",
                }
            ),
            LaunchPrepareErrorClass::Internal,
        )),
    }
}

/// Refuse, before any provider contact, a sealed financial authority that
/// states money in a unit the daemon's ledger cannot hold, or in more than one
/// unit inside the one execution. The refusal keeps its typed code and fields.
fn require_ledger_units(
    admitted: &ryeos_accounting::AdmittedFinancialAuthority,
) -> Result<(), DispatchError> {
    let decoded: ryeos_accounting::ProviderAccountingAuthority =
        serde_json::from_value(admitted.authority.clone()).map_err(|error| {
            preparation_error(
                "financial_authority_invalid",
                format!("admitted financial authority does not decode: {error}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
    ryeos_app::accounting_db::require_provider_authority_units_budgeted(&decoded)
        .map_err(unit_refusal_error)
}

fn unit_refusal_error(error: anyhow::Error) -> DispatchError {
    let string = |value: &str| LaunchDiagnosticScalarWire::String(value.to_owned());
    if let Some(refusal) = ryeos_accounting::BudgetUnitNotBudgeted::find(&error) {
        return DispatchError::LaunchPreparationFailed {
            code: ryeos_accounting::BudgetUnitNotBudgeted::CODE.to_owned(),
            message: refusal.to_string(),
            classification: "configuration".to_owned(),
            binding: None,
            // Scalars only on this wire: the sorted units are comma-joined.
            details: Box::new(BTreeMap::from([
                ("unit_required".to_owned(), string(&refusal.unit_required)),
                ("budget_kind".to_owned(), string(&refusal.budget_kind)),
                (
                    "units_budgeted".to_owned(),
                    string(&refusal.units_budgeted.join(",")),
                ),
            ])),
        };
    }
    if let Some(conflict) = ryeos_accounting::ExecutionUnitConflict::find(&error) {
        return DispatchError::LaunchPreparationFailed {
            code: ryeos_accounting::ExecutionUnitConflict::CODE.to_owned(),
            message: conflict.to_string(),
            classification: "configuration".to_owned(),
            binding: None,
            details: Box::new(BTreeMap::from([
                ("unit_held".to_owned(), string(&conflict.unit_held)),
                ("unit_required".to_owned(), string(&conflict.unit_required)),
            ])),
        };
    }
    preparation_error(
        "financial_authority_invalid",
        format!("{error:#}"),
        LaunchPrepareErrorClass::Internal,
    )
}

/// Validate daemon-wide syntax and size caps for a serialized secondary
/// execution identity before authorization, forwarding, or preparation.
pub fn validate_ref_bindings(ref_bindings: &BTreeMap<String, String>) -> Result<(), DispatchError> {
    if ref_bindings.len() > MAX_REF_BINDINGS {
        return Err(preparation_error(
            "invalid_ref_binding",
            format!("ref_bindings exceeds the daemon limit of {MAX_REF_BINDINGS}"),
            LaunchPrepareErrorClass::Caller,
        ));
    }
    for (name, raw_ref) in ref_bindings {
        if !valid_ref_binding_name(name) {
            return Err(preparation_error_with_binding(
                "invalid_ref_binding",
                format!(
                    "ref binding names must be lower snake case and at most \
                     {MAX_REF_BINDING_NAME_BYTES} bytes"
                ),
                LaunchPrepareErrorClass::Caller,
                None,
            ));
        }
        if raw_ref.len() > MAX_REF_BINDING_VALUE_BYTES {
            return Err(preparation_error_with_binding(
                "invalid_ref_binding",
                format!("ref binding `{name}` exceeds {MAX_REF_BINDING_VALUE_BYTES} UTF-8 bytes"),
                LaunchPrepareErrorClass::Caller,
                Some(name.clone()),
            ));
        }
        let canonical =
            ryeos_engine::canonical_ref::CanonicalRef::parse(raw_ref).map_err(|_| {
                preparation_error_with_binding(
                    "invalid_ref_binding",
                    format!("ref binding `{name}` is not a canonical ref"),
                    LaunchPrepareErrorClass::Caller,
                    Some(name.clone()),
                )
            })?;
        if canonical.to_string() != *raw_ref {
            return Err(preparation_error_with_binding(
                "invalid_ref_binding",
                format!("ref binding `{name}` is not in canonical form"),
                LaunchPrepareErrorClass::Caller,
                Some(name.clone()),
            ));
        }
    }
    Ok(())
}

fn valid_ref_binding_name(name: &str) -> bool {
    ryeos_app::prepared_evidence_attachment::valid_ref_binding_name(name)
}

#[derive(Clone, Copy)]
enum PreparedItemRole<'a> {
    Primary,
    Binding(&'a str),
}

/// Whether a launch admits `canonical_ref` at the ref binding `name` of a
/// runtime contract: its kind, source space and trust class must satisfy
/// `declaration`, the trust classes widened only by what node launch_trust
/// policy admits for the binding's own kind. This is the one judgement the
/// launch applies to every bound item, and a read that lists what could be
/// bound asks it too, so the two cannot disagree. An `Err` is the refusal the
/// launch would give.
pub fn binding_item_admitted(
    kinds: &ryeos_engine::kind_registry::KindRegistry,
    node_policy: Option<&ryeos_node_runtime::node_policy::NodePolicySnapshot>,
    name: &str,
    canonical_ref: &str,
    source_space: ItemSpace,
    trust: TrustClass,
    declaration: &ryeos_engine::runtime_registry::RefBindingDecl,
) -> Result<(), DispatchError> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(canonical_ref)
        .map_err(|error| DispatchError::InvalidRef(canonical_ref.to_owned(), error.to_string()))?;
    let binding_allowed_trust = super::launch_trust_gate::binding_allowed_trust(
        kinds,
        node_policy,
        &canonical.kind,
        &declaration.allowed_trust,
    )?;
    validate_prepared_item(
        PreparedItemRole::Binding(name),
        canonical_ref,
        source_space,
        trust,
        &declaration.allowed_kinds,
        &declaration.allowed_spaces,
        &binding_allowed_trust,
    )
}

fn validate_prepared_item(
    role: PreparedItemRole<'_>,
    canonical_ref: &str,
    source_space: ItemSpace,
    trust: TrustClass,
    allowed_kinds: &[String],
    allowed_spaces: &[LaunchItemSpace],
    allowed_trust: &[TrustClass],
) -> Result<(), DispatchError> {
    let display_name = match role {
        PreparedItemRole::Primary => "primary",
        PreparedItemRole::Binding(name) => name,
    };
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(canonical_ref)
        .map_err(|error| DispatchError::InvalidRef(canonical_ref.to_owned(), error.to_string()))?;
    if !allowed_kinds.contains(&canonical.kind) {
        let (code, binding) = match role {
            PreparedItemRole::Primary => ("invalid_primary_kind", None),
            PreparedItemRole::Binding(name) => {
                ("ref_binding_kind_not_allowed", Some(name.to_owned()))
            }
        };
        return Err(preparation_error_with_binding(
            code,
            format!("{display_name} kind `{}` is not allowed", canonical.kind),
            LaunchPrepareErrorClass::Caller,
            binding,
        ));
    }
    let space = match source_space {
        ItemSpace::Bundle => LaunchItemSpace::Bundle,
        ItemSpace::Project => LaunchItemSpace::Project,
        ItemSpace::Node => LaunchItemSpace::Node,
    };
    if !allowed_spaces.contains(&space) {
        let (code, binding) = match role {
            PreparedItemRole::Primary => ("primary_space_not_allowed", None),
            PreparedItemRole::Binding(name) => {
                ("ref_binding_space_not_allowed", Some(name.to_owned()))
            }
        };
        return Err(launch_policy_forbidden(
            code,
            format!("{display_name} source space is not allowed"),
            binding,
        ));
    }
    if !allowed_trust.contains(&trust) {
        let (code, binding) = match role {
            PreparedItemRole::Primary => ("primary_untrusted", None),
            PreparedItemRole::Binding(name) => ("ref_binding_untrusted", Some(name.to_owned())),
        };
        return Err(launch_policy_forbidden(
            code,
            format!("{display_name} trust class is not allowed"),
            binding,
        ));
    }
    Ok(())
}

fn prepared_item_wire(
    resolution: &ResolutionOutput,
) -> Result<LaunchPreparedItemWire, DispatchError> {
    Ok(LaunchPreparedItemWire {
        canonical_ref: resolution.root.resolved_ref.clone(),
        source_space: item_space_wire(resolution.root.source_space),
        effective_trust_class: trust_wire(resolution.effective_trust_class),
        composed: LaunchComposedViewWire {
            composed: resolution.composed.composed.clone(),
            derived: resolution
                .composed
                .derived
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            policy_facts: resolution
                .composed
                .policy_facts
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        },
        resolution_digest: serde_json::to_value(resolution.as_launched_digest())
            .map_err(|error| DispatchError::Internal(error.into()))?,
    })
}

fn validate_result(
    contract: &ryeos_engine::runtime_registry::LaunchContractDecl,
    ref_bindings: &BTreeMap<String, String>,
    config_inputs: &BTreeMap<String, LaunchConfigSnapshotWire>,
    result: &mut ryeos_handler_protocol::LaunchPrepareSuccess,
) -> Result<(), DispatchError> {
    let expected: BTreeSet<_> = contract.required_runtime_data.iter().collect();
    let actual: BTreeSet<_> = result.runtime_data.keys().collect();
    if actual != expected {
        return Err(preparation_error(
            "launch_preparer_runtime_data_mismatch",
            format!(
                "runtime_data keys do not match signed contract: expected {expected:?}, got {actual:?}"
            ),
            LaunchPrepareErrorClass::Internal,
        ));
    }
    let mut aggregate = 0usize;
    for (name, value) in &result.runtime_data {
        aggregate = aggregate.saturating_add(validate_json_value(
            name,
            value,
            MAX_RUNTIME_DATA_VALUE_BYTES,
        )?);
    }
    if aggregate > MAX_RUNTIME_DATA_BYTES {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            "aggregate runtime_data exceeds daemon limit",
            LaunchPrepareErrorClass::Internal,
        ));
    }

    if result.required_secrets.len() > MAX_SECRET_ORIGINS {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            "too many symbolic secret origins",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    let allowed_secrets: BTreeSet<_> = contract.secret_policy.allowed_names.iter().collect();
    let mut unique_names = BTreeSet::new();
    let mut unique_origins = BTreeMap::new();
    for requirement in &result.required_secrets {
        if !allowed_secrets.contains(&requirement.name) {
            return Err(preparation_error(
                "launch_secret_not_allowed",
                format!(
                    "secret `{}` is not allowed by the signed contract",
                    requirement.name
                ),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        validate_secret_origin(&requirement.origin, ref_bindings, config_inputs)?;
        let origin_value = serde_json::to_value(&requirement.origin)
            .map_err(|error| DispatchError::Internal(error.into()))?;
        let origin = lillux::canonical_json(&origin_value).map_err(|error| {
            preparation_error(
                "launch_secret_origin_invalid",
                format!("secret origin cannot be represented as canonical JSON: {error}"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        unique_origins
            .entry((requirement.name.clone(), origin))
            .or_insert_with(|| requirement.clone());
        unique_names.insert(requirement.name.clone());
    }
    result.required_secrets = unique_origins.into_values().collect();
    if result.required_secrets.len() > MAX_SECRET_ORIGINS {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            "too many deduplicated symbolic secret origins",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    if unique_names.len() > MAX_SECRET_NAMES
        || unique_names.len() > usize::from(contract.secret_policy.max_requirements)
    {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            "symbolic secret requirement limit exceeded",
            LaunchPrepareErrorClass::Internal,
        ));
    }

    let mut facts_bytes = 0usize;
    for (name, declaration) in &contract.runtime_facts {
        if declaration.required && !result.runtime_facts.contains_key(name) {
            return Err(preparation_error(
                "runtime_fact_missing",
                format!("required runtime fact `{name}` is missing"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
    }
    for (name, value) in &result.runtime_facts {
        let declaration = contract.runtime_facts.get(name).ok_or_else(|| {
            preparation_error(
                "runtime_fact_undeclared",
                format!("runtime fact `{name}` is undeclared"),
                LaunchPrepareErrorClass::Internal,
            )
        })?;
        let kind_ok = match declaration.kind {
            RuntimeFactKind::Bool => value.is_boolean(),
            RuntimeFactKind::Integer => value.as_i64().is_some() || value.as_u64().is_some(),
            RuntimeFactKind::String => value.is_string(),
            RuntimeFactKind::Json => true,
        };
        if !kind_ok {
            return Err(preparation_error(
                "runtime_fact_type_invalid",
                format!("runtime fact `{name}` has the wrong type"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        let bytes = canonical_json_len(name, value)?;
        if bytes > declaration.max_bytes as usize {
            return Err(preparation_error(
                "runtime_fact_too_large",
                format!("runtime fact `{name}` exceeds its signed size"),
                LaunchPrepareErrorClass::Internal,
            ));
        }
        facts_bytes = facts_bytes.saturating_add(bytes);
    }
    if facts_bytes > MAX_RUNTIME_FACT_BYTES {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            "aggregate runtime facts exceed daemon limit",
            LaunchPrepareErrorClass::Internal,
        ));
    }
    Ok(())
}

fn validate_secret_origin(
    origin: &LaunchSecretOriginWire,
    ref_bindings: &BTreeMap<String, String>,
    config_inputs: &BTreeMap<String, LaunchConfigSnapshotWire>,
) -> Result<(), DispatchError> {
    match origin {
        LaunchSecretOriginWire::Binding { name } if ref_bindings.contains_key(name) => Ok(()),
        LaunchSecretOriginWire::Binding { name } => Err(preparation_error(
            "launch_secret_origin_invalid",
            format!("unknown binding origin `{name}`"),
            LaunchPrepareErrorClass::Internal,
        )),
        LaunchSecretOriginWire::ConfigInput {
            name,
            canonical_id,
            value_digest,
        } => {
            let valid = match config_inputs.get(name) {
                Some(LaunchConfigSnapshotWire::Item {
                    present: true,
                    value_digest: Some(actual),
                    contributors,
                    ..
                }) => {
                    actual == value_digest
                        && contributors
                            .iter()
                            .any(|source| source.canonical_id == *canonical_id)
                }
                Some(LaunchConfigSnapshotWire::Catalog { entries }) => entries
                    .get(canonical_id)
                    .is_some_and(|entry| entry.value_digest == *value_digest),
                _ => false,
            };
            if valid {
                Ok(())
            } else {
                Err(preparation_error(
                    "launch_secret_origin_invalid",
                    format!(
                        "config origin `{name}/{canonical_id}` does not match its verified snapshot"
                    ),
                    LaunchPrepareErrorClass::Internal,
                ))
            }
        }
    }
}

fn validate_json_value(
    name: &str,
    value: &Value,
    max_bytes: usize,
) -> Result<usize, DispatchError> {
    if json_depth(value) > MAX_JSON_DEPTH {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            format!("`{name}` exceeds JSON depth limit"),
            LaunchPrepareErrorClass::Internal,
        ));
    }
    let bytes = canonical_json_len(name, value)?;
    if bytes > max_bytes {
        return Err(preparation_error(
            "launch_preparer_limit_exceeded",
            format!("`{name}` exceeds byte limit"),
            LaunchPrepareErrorClass::Internal,
        ));
    }
    Ok(bytes)
}

fn canonical_json_len(name: &str, value: &Value) -> Result<usize, DispatchError> {
    lillux::canonical_json(value)
        .map(|canonical| canonical.len())
        .map_err(|error| {
            preparation_error(
                "launch_preparer_value_not_canonical",
                format!("`{name}` cannot be represented as canonical JSON: {error}"),
                LaunchPrepareErrorClass::Internal,
            )
        })
}

fn json_depth(value: &Value) -> usize {
    match value {
        Value::Array(values) => 1 + values.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(values) => 1 + values.values().map(json_depth).max().unwrap_or(0),
        _ => 1,
    }
}

/// The capability list a launch's principal carries: a local principal's
/// scopes (a route invoker's are the ones its signed route sealed), or a
/// delegated caller's delegated scopes.
pub(crate) fn principal_scopes(principal: &EffectivePrincipal) -> Vec<String> {
    match principal {
        EffectivePrincipal::Local(principal) => principal.scopes.clone(),
        EffectivePrincipal::Delegated(principal) => principal.delegated_scopes.clone(),
    }
}

fn item_space_wire(space: ItemSpace) -> ItemSpaceWire {
    match space {
        ItemSpace::Bundle => ItemSpaceWire::Bundle,
        ItemSpace::Project => ItemSpaceWire::Project,
        ItemSpace::Node => ItemSpaceWire::Node,
    }
}

fn trust_wire(trust: TrustClass) -> TrustClassWire {
    match trust {
        TrustClass::TrustedBundle => TrustClassWire::TrustedBundle,
        TrustClass::TrustedProject => TrustClassWire::TrustedProject,
        TrustClass::TrustedNode => TrustClassWire::TrustedNode,
        TrustClass::UntrustedProject => TrustClassWire::UntrustedProject,
        TrustClass::Unsigned => TrustClassWire::Unsigned,
    }
}

fn map_binding_resolution_error(
    binding: &str,
    error: ryeos_engine::resolution::ResolutionError,
) -> DispatchError {
    use ryeos_engine::resolution::ResolutionError;

    let detail = error.to_string();
    // A binding whose item a signer's standing refuses answers with that
    // refusal's own code, as a launch item does; any other integrity failure
    // keeps the binding's generic code.
    if let ResolutionError::IntegrityFailure {
        refusal: Some(refusal),
        ..
    } = &error
    {
        return DispatchError::Internal(
            anyhow::Error::new(EngineError::Shared(std::sync::Arc::clone(refusal)))
                .context(format!("binding `{binding}` is refused")),
        );
    }
    match error {
        ResolutionError::MissingItem { .. } => DispatchError::LaunchResourceNotFound {
            code: "ref_binding_not_found".to_owned(),
            message: format!("ref binding `{binding}` was not found"),
            binding: Some(binding.to_owned()),
        },
        ResolutionError::CycleDetected { .. }
        | ResolutionError::MaxDepthExceeded { .. }
        | ResolutionError::AliasMaxDepthExceeded { .. }
        | ResolutionError::AliasCycle { .. }
        | ResolutionError::UnknownAlias { .. }
        | ResolutionError::IntegrityFailure { .. }
        | ResolutionError::MetadataAnchoringFailed { .. }
        | ResolutionError::KindNotExecutable { .. }
        | ResolutionError::ProjectShadowsBundleItem { .. }
        | ResolutionError::ComposedValueContractViolation { .. }
        | ResolutionError::SourceValueContractViolation { .. } => preparation_error_with_binding(
            "ref_binding_resolution_failed",
            format!("binding `{binding}` has an invalid definition: {detail}"),
            LaunchPrepareErrorClass::Configuration,
            Some(binding.to_owned()),
        ),
        ResolutionError::StepFailed { class, .. } => {
            use ryeos_engine::resolution::ResolutionFailureClass;

            let classification = match class {
                ResolutionFailureClass::InvalidDefinition => LaunchPrepareErrorClass::Configuration,
                // Binding resolution may follow admission, so a busy fork
                // window stays the generic unavailable refusal here and is
                // never offered for automatic retry.
                ResolutionFailureClass::DependencyUnavailable
                | ResolutionFailureClass::ProcessCreationBusy => {
                    return host_preparation_error_with_binding(
                        "ref_binding_resolution_failed",
                        format!(
                            "binding `{binding}` resolution dependency is unavailable: {detail}"
                        ),
                        "unavailable",
                        Some(binding.to_owned()),
                    );
                }
                ResolutionFailureClass::InternalInvariant => LaunchPrepareErrorClass::Internal,
            };
            preparation_error_with_binding(
                "ref_binding_resolution_failed",
                format!("binding `{binding}` resolution failed: {detail}"),
                classification,
                Some(binding.to_owned()),
            )
        }
    }
}

fn map_launch_preparer_host_error(error: EngineError) -> DispatchError {
    match error {
        EngineError::LaunchPreparerUnavailable { detail, .. } => {
            host_preparation_error("launch_preparer_unavailable", detail, "unavailable")
        }
        EngineError::LaunchPreparerLimitExceeded { detail, .. } => {
            host_preparation_error("launch_preparer_limit_exceeded", detail, "internal")
        }
        EngineError::LaunchPreparerProtocolInvalid { detail, .. } => {
            host_preparation_error("launch_preparer_protocol_invalid", detail, "internal")
        }
        other => host_preparation_error(
            "launch_preparer_protocol_invalid",
            other.to_string(),
            "internal",
        ),
    }
}

fn map_launch_config_error(error: EngineError) -> DispatchError {
    match error {
        EngineError::LaunchConfigMissing { input, detail } => preparation_error(
            "launch_config_missing",
            format!("launch config input `{input}` is missing: {detail}"),
            LaunchPrepareErrorClass::Configuration,
        ),
        EngineError::LaunchConfigPolicyDenied {
            code,
            input,
            detail,
        } => launch_policy_forbidden(
            code,
            format!("launch config input `{input}` is forbidden: {detail}"),
            None,
        ),
        other => preparation_error(
            "launch_config_invalid",
            other.to_string(),
            LaunchPrepareErrorClass::Configuration,
        ),
    }
}

fn handler_preparation_error(
    error: LaunchPrepareError,
    ref_bindings: &BTreeMap<String, String>,
) -> DispatchError {
    if let Err(reason) = validate_handler_error(&error, ref_bindings) {
        return host_preparation_error("launch_preparer_protocol_invalid", reason, "internal");
    }
    let classification = match error.classification {
        LaunchPrepareErrorClass::Caller => "caller",
        LaunchPrepareErrorClass::Configuration => "configuration",
        LaunchPrepareErrorClass::Internal => "internal",
    };
    DispatchError::LaunchPreparationFailed {
        code: error.code,
        message: error.message,
        classification: classification.to_owned(),
        binding: error.binding,
        details: Box::new(error.details),
    }
}

fn validate_handler_error(
    error: &LaunchPrepareError,
    ref_bindings: &BTreeMap<String, String>,
) -> Result<(), String> {
    if !valid_launch_name(&error.code, MAX_HANDLER_ERROR_CODE_BYTES) {
        return Err("launch-preparer error code is not a bounded lower-snake-case name".to_owned());
    }
    if error.message.len() > MAX_HANDLER_ERROR_MESSAGE_BYTES
        || error.message.contains('\n')
        || error.message.contains('\r')
    {
        return Err("launch-preparer error message is not a bounded single line".to_owned());
    }
    if let Some(binding) = &error.binding
        && !ref_bindings.contains_key(binding)
    {
        return Err(format!(
            "launch-preparer error names unknown binding `{binding}`"
        ));
    }
    if error.details.len() > MAX_HANDLER_ERROR_DETAILS {
        return Err("launch-preparer error details exceed the key limit".to_owned());
    }
    for (key, value) in &error.details {
        if !valid_launch_name(key, MAX_HANDLER_ERROR_CODE_BYTES) {
            return Err(format!(
                "launch-preparer error detail key `{key}` is invalid"
            ));
        }
        if let LaunchDiagnosticScalarWire::String(value) = value
            && value.len() > MAX_HANDLER_ERROR_DETAIL_STRING_BYTES
        {
            return Err(format!(
                "launch-preparer error detail `{key}` exceeds the string limit"
            ));
        }
    }
    let value = serde_json::to_value(&error.details)
        .map_err(|encode| format!("encode launch-preparer error details: {encode}"))?;
    let canonical = lillux::canonical_json(&value)
        .map_err(|encode| format!("canonicalize launch-preparer error details: {encode}"))?;
    if canonical.len() > MAX_HANDLER_ERROR_DETAILS_BYTES {
        return Err("launch-preparer error details exceed the aggregate byte limit".to_owned());
    }
    Ok(())
}

fn valid_launch_name(name: &str, max_bytes: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_bytes
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && !name.ends_with('_')
        && !name.contains("__")
}

fn preparation_error(
    code: impl Into<String>,
    message: impl Into<String>,
    classification: LaunchPrepareErrorClass,
) -> DispatchError {
    preparation_error_with_binding(code, message, classification, None)
}

fn preparation_error_with_binding(
    code: impl Into<String>,
    message: impl Into<String>,
    classification: LaunchPrepareErrorClass,
    binding: Option<String>,
) -> DispatchError {
    let classification = match classification {
        LaunchPrepareErrorClass::Caller => "caller",
        LaunchPrepareErrorClass::Configuration => "configuration",
        LaunchPrepareErrorClass::Internal => "internal",
    };
    DispatchError::LaunchPreparationFailed {
        code: code.into(),
        message: message.into(),
        classification: classification.to_owned(),
        binding,
        details: Box::new(BTreeMap::new()),
    }
}

fn host_preparation_error(
    code: impl Into<String>,
    message: impl Into<String>,
    classification: &'static str,
) -> DispatchError {
    host_preparation_error_with_binding(code, message, classification, None)
}

fn host_preparation_error_with_binding(
    code: impl Into<String>,
    message: impl Into<String>,
    classification: &'static str,
    binding: Option<String>,
) -> DispatchError {
    DispatchError::LaunchPreparationFailed {
        code: code.into(),
        message: message.into(),
        classification: classification.to_owned(),
        binding,
        details: Box::new(BTreeMap::new()),
    }
}

fn launch_policy_forbidden(
    code: impl Into<String>,
    message: impl Into<String>,
    binding: Option<String>,
) -> DispatchError {
    DispatchError::LaunchPolicyForbidden {
        code: code.into(),
        message: message.into(),
        binding,
    }
}

#[cfg(test)]
mod rebound_continuation_classification_tests {
    use super::*;

    /// Prepared-launch fields an operator rebind continuation must hold equal
    /// to its source. Together with the replaced fields the state layer
    /// declares, and `binding_records` (replaced at the rebound names only),
    /// this is every field of [`PreparedRuntimeLaunch`].
    const HELD_EQUAL_ON_REBIND: &[&str] = &[
        "admitted_sessions",
        "content_dependencies",
        "environment_contributions",
        "evidence_attachments",
        "execution_dependencies",
        "filesystem_authority_ceiling",
        "network_authority_ceiling",
        "project_result_requirement",
        "resource_authority_ceiling",
        "target_requirement",
    ];

    #[test]
    fn every_prepared_launch_field_is_classified_for_a_rebound_continuation() {
        // Built field by field, so a field added to the struct does not
        // compile here until it is given a place in one of the lists.
        let prepared = PreparedRuntimeLaunch {
            project_result_requirement: ProjectResultRequirement::None,
            filesystem_authority_ceiling:
                ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            network_authority_ceiling:
                ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
            target_requirement: None,
            resource_authority_ceiling:
                ryeos_engine::contracts::ExecutionResourceAuthorityCeiling::NodePolicy,
            runtime_data: Default::default(),
            required_secrets: Vec::new(),
            runtime_facts: Default::default(),
            binding_records: Default::default(),
            execution_dependencies: Default::default(),
            content_dependencies: Default::default(),
            evidence_attachments: Default::default(),
            environment_contributions: Default::default(),
            admitted_sessions: Default::default(),
            config_contributors: Vec::new(),
            financial_authority: None,
            external_effect_authority: None,
        };
        let value = serde_json::to_value(&prepared).expect("prepared launch value");
        let fields: BTreeSet<&str> = value
            .as_object()
            .expect("prepared launch object")
            .keys()
            .map(String::as_str)
            .collect();
        let replaced: BTreeSet<&str> = ryeos_state::objects::REBOUND_PREPARED_LAUNCH_FIELDS
            .iter()
            .copied()
            .collect();
        let held: BTreeSet<&str> = HELD_EQUAL_ON_REBIND.iter().copied().collect();
        assert!(replaced.is_disjoint(&held));
        assert!(!replaced.contains("binding_records") && !held.contains("binding_records"));
        let classified: BTreeSet<&str> = replaced
            .union(&held)
            .copied()
            .chain(std::iter::once("binding_records"))
            .collect();
        assert_eq!(fields, classified);
    }
}

#[cfg(test)]
mod recording_depth_delegation_tests {
    use super::*;
    use serde_json::json;

    const SESSION: &str = "protocol:ryeos/core/structured_session";

    fn runtime(source: &str) -> ryeos_engine::runtime_registry::RuntimeYaml {
        serde_yaml::from_str(source).unwrap()
    }

    fn delegating_runtime() -> ryeos_engine::runtime_registry::RuntimeYaml {
        runtime(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/runtimes/worker-execution-runtime.yaml",
        )))
    }

    fn error_code(result: Result<(), DispatchError>) -> String {
        result.unwrap_err().code().to_owned()
    }

    #[test]
    fn the_shipped_worker_execution_runtime_delegates_and_declares_nothing_itself() {
        let runtime = delegating_runtime();
        assert!(runtime.recording_depth_judged_by.is_some());
        assert!(runtime.recording_depths.is_empty());
    }

    #[test]
    fn a_marker_with_no_worker_or_with_two_workers_is_refused_typed() {
        let protocols = ryeos_engine::protocols::ProtocolRegistry::empty();
        let worker = json!({"execution_protocol": SESSION});
        for workers in [Vec::new(), vec![&worker, &worker]] {
            let result = admit_worker_depth(&delegating_runtime(), &protocols, &workers);
            assert_eq!(error_code(result), "recording_depth_unavailable");
        }
    }

    #[test]
    fn a_worker_naming_the_runtime_protocol_is_refused_with_its_own_code() {
        let protocols = ryeos_engine::protocols::ProtocolRegistry::empty();
        let worker = json!({
            "execution_protocol": SESSION,
            "recording_depths": [
                {"protocol": SESSION, "depth": "structured"},
                {"protocol": "protocol:ryeos/core/runtime", "depth": "structured"},
            ],
        });
        let result = admit_worker_depth(&delegating_runtime(), &protocols, &[&worker]);
        assert_eq!(error_code(result), "recording_depth_foreign_protocol");
    }

    #[test]
    fn a_runtime_without_the_marker_is_not_judged_here() {
        let own = runtime(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/graph/.ryeos/runtimes/graph-runtime.yaml",
        )));
        assert!(own.recording_depth_judged_by.is_none());
        admit_worker_depth(
            &own,
            &ryeos_engine::protocols::ProtocolRegistry::empty(),
            &[],
        )
        .unwrap();
    }
}

#[cfg(test)]
mod financial_authority_unit_tests {
    use super::*;
    use ryeos_accounting::{
        BillableDimension, ChargeReconciliationAuthority, ClosedBillableDimensionSet, HexDigest,
        ProviderAccountingAuthority, SPEND_TARIFF_SCHEMA_VERSION, SpendBoundAuthority,
        SpendBoundCertificate, SpendTariffDocument, UsdNanos,
    };

    fn digest_of(tag: &str) -> HexDigest {
        HexDigest::new(lillux::sha256_hex(tag.as_bytes())).unwrap()
    }

    fn paid_authority(unit: &str) -> serde_json::Value {
        let covered = ClosedBillableDimensionSet::new(vec![
            BillableDimension::InputTokens,
            BillableDimension::OutputTokens,
        ])
        .unwrap();
        let tariff = SpendTariffDocument {
            schema_version: SPEND_TARIFF_SCHEMA_VERSION,
            unit: unit.to_string(),
            pricing_generation: "gen-1".to_string(),
            input_per_million: Some(UsdNanos::parse_canonical("2").unwrap()),
            output_per_million: Some(UsdNanos::parse_canonical("10").unwrap()),
            reasoning_per_million: None,
            cache_read_per_million: None,
            cache_miss_per_million: None,
            cache_write_per_million: None,
            per_request: None,
            covered_dimensions: covered.clone(),
            expires_at_ms: None,
        };
        let authority = ProviderAccountingAuthority {
            authority_digest: digest_of("placeholder"),
            config_hash: "cfg".to_string(),
            config_value_digest: digest_of("cfg-value"),
            billing_principal_digest: digest_of("principal"),
            credential_authority_generation: "cred-gen-1".to_string(),
            pricing_contract_subject_digest: digest_of("subject"),
            provider_id: "route".to_string(),
            model_name: "model".to_string(),
            matched_profile: None,
            spend_bound: SpendBoundAuthority::Paid {
                maximum: UsdNanos::parse_canonical("0.5").unwrap(),
                certificate: SpendBoundCertificate::DerivedWorstCaseCharge {
                    tariff_contract_digest: tariff.digest().unwrap(),
                    request_limit_digest: digest_of("request-limit"),
                    covered_dimensions: covered,
                    unit: unit.to_string(),
                    pricing_generation: "gen-1".to_string(),
                    expires_at_ms: None,
                },
            },
            reconciliation: ChargeReconciliationAuthority::DeterministicTariff { tariff },
        }
        .sealed()
        .unwrap();
        serde_json::to_value(authority).unwrap()
    }

    #[test]
    fn a_usd_authority_is_admitted_to_the_ledger() {
        let admitted = ryeos_accounting::admit_financial_authority(paid_authority("usd")).unwrap();
        require_ledger_units(&admitted).unwrap();
    }

    #[test]
    fn a_non_usd_authority_is_refused_at_admission_with_the_typed_code() {
        let admitted = ryeos_accounting::admit_financial_authority(paid_authority("eur")).unwrap();
        match require_ledger_units(&admitted).unwrap_err() {
            DispatchError::LaunchPreparationFailed {
                code,
                classification,
                details,
                ..
            } => {
                assert_eq!(code, "budget_unit_not_budgeted");
                assert_eq!(classification, "configuration");
                assert!(
                    matches!(
                        details.get("units_budgeted"),
                        Some(LaunchDiagnosticScalarWire::String(value)) if value == "usd"
                    ),
                    "units_budgeted"
                );
                assert!(
                    matches!(
                        details.get("unit_required"),
                        Some(LaunchDiagnosticScalarWire::String(value)) if value == "eur"
                    ),
                    "unit_required"
                );
                assert!(
                    matches!(
                        details.get("budget_kind"),
                        Some(LaunchDiagnosticScalarWire::String(value)) if value == "ledger"
                    ),
                    "budget_kind"
                );
            }
            other => panic!("expected a launch preparation refusal, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod binding_refusal_tests {
    use super::*;
    use ryeos_engine::resolution::ResolutionError;
    use ryeos_engine::trust::TrustError;

    fn standing_refusals() -> Vec<TrustError> {
        let fp = || "ab".repeat(32);
        vec![
            TrustError::SignerRevoked {
                fingerprint: fp(),
                label: "l".into(),
            },
            TrustError::SignerRetired {
                fingerprint: fp(),
                label: "l".into(),
                path: "p".into(),
            },
            TrustError::SignerRetiredUnheld {
                fingerprint: fp(),
                label: "l".into(),
                path: "p".into(),
                digest: "d".into(),
            },
            TrustError::SignerOutOfScope {
                fingerprint: fp(),
                label: "l".into(),
                scope: "s".into(),
                kind: "tool".into(),
                space: "bundle".into(),
                project: String::new(),
            },
            TrustError::PrincipalKeyRevoked {
                fingerprint: fp(),
                principal: format!("pid:v1:{}", "34".repeat(32)),
            },
            TrustError::OwnerRecordConflict { reason: "r".into() },
        ]
    }

    #[test]
    fn a_binding_refused_by_a_signers_standing_answers_that_refusals_own_code_and_status() {
        for refusal in standing_refusals() {
            let code = refusal.code();
            let status = refusal.signer_standing_status();
            let error = map_binding_resolution_error(
                "model",
                ResolutionError::IntegrityFailure {
                    item_ref: "tool:x".into(),
                    reason: refusal.to_string(),
                    refusal: Some(std::sync::Arc::new(EngineError::Trust(refusal))),
                },
            );
            assert_eq!(error.code(), code);
            assert_eq!(error.http_status().as_u16(), status, "{code}");
        }
    }

    #[test]
    fn a_binding_integrity_failure_that_is_not_a_standing_refusal_keeps_the_binding_code() {
        let error = map_binding_resolution_error(
            "model",
            ResolutionError::IntegrityFailure {
                item_ref: "tool:x".into(),
                reason: "bad signature".into(),
                refusal: None,
            },
        );
        assert_eq!(error.code(), "ref_binding_resolution_failed");
    }
}
