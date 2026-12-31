//! Finite product qualification policy and compact node testimony.
//!
//! These types do not execute a verifier or authorize its claims. The app
//! proves an independently completed admitted verifier, including its actual
//! subject realization, before signing. Attestation's existing subject edge
//! retains the product manifest, while the typed qualification contract retains
//! its exact product/qualification witnesses. Historical program and terminal
//! coordinates remain non-owning node testimony, not independent full-run proof.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::composition::{ProductRelationshipConsumer, ResolvedExternalProductSelections};
use super::publication::ProductCaptureCoordinate;
use super::transfer::ProductWitnessSource;
use super::{validate_canonical_unsuffixed_ref, validate_hash, validate_name};
use crate::Signer;
use crate::objects::{
    AdmittedLaunchArtifactIdentity, Attestation, EffectiveSourceClosureProjection,
    ExecutableSearchPathEntry, ExternalContentMode, ExternalContentRealizationSet,
    SessionProcessEnvironmentValue, canonical_value_digest, validate_session_process_environment,
};

/// How a qualification or its testimony was refused at admission: by the
/// receiving policy, or because what it was issued or accepted against has
/// since moved on. Both are caller-curable conflicts, never server faults;
/// each travels as an `anyhow` cause and keeps its message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualificationRefusalClass {
    /// The signed policy does not allow this lane, attester, claim, verifier
    /// or origin holding.
    PolicyDenied,
    /// The qualification, acceptance or testimony no longer matches the
    /// current policy, verifier or artifact, or is expired or out of its
    /// issue window; only a fresh issue or acceptance cures it.
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualificationRefused {
    pub class: QualificationRefusalClass,
    message: String,
    /// For a verifier whose launch plan differs from its re-derivation: the
    /// JSON pointers of the plan fields that differ, never their values.
    differing_plan_paths: Vec<String>,
}

impl QualificationRefused {
    pub const POLICY_DENIED_CODE: &'static str = "qualification_policy_denied";
    pub const STALE_CODE: &'static str = "qualification_stale";

    pub fn policy_denied(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            class: QualificationRefusalClass::PolicyDenied,
            message: message.into(),
            differing_plan_paths: Vec::new(),
        })
    }

    pub fn stale(message: impl Into<String>) -> anyhow::Error {
        Self::stale_with_plan_paths(message, Vec::new())
    }

    /// A stale refusal naming the plan fields (JSON pointers, no values) at
    /// which the verifier's launch plan and its re-derivation differ.
    pub fn stale_with_plan_paths(
        message: impl Into<String>,
        differing_plan_paths: Vec<String>,
    ) -> anyhow::Error {
        anyhow::Error::new(Self {
            class: QualificationRefusalClass::Stale,
            message: message.into(),
            differing_plan_paths,
        })
    }

    /// The plan field paths that differ; empty unless a launch plan was
    /// compared with its re-derivation.
    pub fn differing_plan_paths(&self) -> &[String] {
        &self.differing_plan_paths
    }

    /// Structured details for a caller-visible error body, when there are any.
    pub fn details(&self) -> Option<Value> {
        (!self.differing_plan_paths.is_empty())
            .then(|| serde_json::json!({ "differing_plan_paths": self.differing_plan_paths }))
    }

    pub fn code(&self) -> &'static str {
        match self.class {
            QualificationRefusalClass::PolicyDenied => Self::POLICY_DENIED_CODE,
            QualificationRefusalClass::Stale => Self::STALE_CODE,
        }
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for QualificationRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for QualificationRefused {}

pub mod remote_verifier_source;

pub const PRODUCT_QUALIFICATION_POLICY_SCHEMA: &str = "ryeos.product_qualification_policy.v5";
pub const PRODUCT_QUALIFICATION_CONSUMER_WORKER_REQUEST_SCHEMA: &str =
    "ryeos.qualification_worker_request.v5";
pub const PRODUCT_QUALIFICATION_RESULT_SCHEMA: &str = "ryeos.product_qualification_result.v1";
// Current-only cut: an immutable v14 qualification head at the same
// coordinate cannot be replaced by v15. Reissuance requires a fresh
// coordinate or separately recovered node state; this decoder does not adopt
// predecessor testimony.
pub const PRODUCT_QUALIFICATION_EVIDENCE_SCHEMA: &str = "ryeos.product_qualification_evidence.v16";
pub const PRODUCT_QUALIFICATION_ATTESTATION_POLICY: &str = "ryeos.product_qualification.v1";
pub const PRODUCT_QUALIFICATION_CLAIM: &str = "retained_product_qualified";
pub const MAX_PRODUCT_QUALIFICATION_CLAIMS: usize = 32;
pub const MAX_PRODUCT_QUALIFICATION_POLICY_BYTES: usize = 16 * 1024;
pub const MAX_PRODUCT_QUALIFICATION_RESULT_BYTES: usize = 16 * 1024;
pub const MAX_PRODUCT_QUALIFICATION_SELECTIONS_BYTES: usize = 16 * 1024;
pub const MAX_PRODUCT_QUALIFICATION_EVIDENCE_BYTES: usize = 64 * 1024;
pub const MAX_PRODUCT_QUALIFICATION_CONSUMER_CONTENT_BYTES: usize = 24 * 1024;
pub const MAX_PRODUCT_QUALIFICATION_PARTICIPANTS: usize = 16;
pub const MAX_PRODUCT_QUALIFICATION_PRODUCER_SCENARIOS: usize = 8;
pub const MAX_PRODUCT_QUALIFICATION_CALL_ID_BYTES: usize = 128;
const MAX_PROBE_VALUE_BYTES: usize = 8 * 1024;

/// What the node actually proved about a direct verifier after its target
/// was reaped. A trusted process group is not whole-descendant containment:
/// a child may create another session. Signed policy must explicitly allow
/// that weaker controller lane; hard claims require a scoped observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierProcessSettlementAuthority {
    ScopeEmpty,
    /// The retained containment of the verifier's descendants (its private
    /// PID-namespace init) is gone, so every descendant, including one that
    /// left the process group, is gone. Settlement is as complete as
    /// `ScopeEmpty`; it names a different mechanism and, unlike a scope, was
    /// never able to freeze the tree. A policy naming `scope_empty` therefore
    /// does not accept it, while one naming this accepts either.
    ContainmentEmpty,
    TrustedProcessGroupAbsent,
}

impl VerifierProcessSettlementAuthority {
    /// Whether a settlement of this authority meets a policy or checker `minimum`.
    pub fn satisfies(self, minimum: Self) -> bool {
        self == minimum
            || (minimum == Self::TrustedProcessGroupAbsent
                && matches!(self, Self::ScopeEmpty | Self::ContainmentEmpty))
            || (minimum == Self::ContainmentEmpty && self == Self::ScopeEmpty)
    }
}

/// One signed Config's finite verifier allowance. Probe parameters are static
/// signed inputs; output target compatibility is ecosystem meaning, not a
/// daemon interpretation of the builder's platform or an executable filename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationPolicy {
    pub schema: String,
    pub verifier_ref: String,
    pub subject_declaration_id: String,
    pub allowed_claims: Vec<String>,
    /// Weakest settlement a direct verifier may record. Required exactly when
    /// the policy has no consumer context; a consumer policy takes its
    /// settlement requirement from the holding of the protocol the node
    /// selects for the verifier, so it names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_verifier_process_settlement: Option<VerifierProcessSettlementAuthority>,
    pub verifier_parameters: Value,
    /// Signed consumer closure that a runtime-qualification verifier must
    /// exercise. This declaration is not itself evidence of admission: the
    /// launch and proof owners must resolve these refs from one checked
    /// Bundle generation and join them to the selected relationship.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_execution_context: Option<ProductQualificationConsumerExecutionContext>,
    /// Finite signed alternatives for one selected producer attempt per
    /// admitted verifier root. A ref is only source identity, not permission
    /// to launch: the daemon must resolve and admit a typed Bundle recipe.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub producer_scenarios: BTreeMap<String, ProductQualificationProducerScenario>,
    /// The launch shape a verifier with no remote consumer attempt declares
    /// its runtime qualified for. The proof retains it as declared, never as
    /// measured. A remote consumer qualification takes its shape from its
    /// scenario instead, so a policy that has remote scenarios declares none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_shape: Option<ryeos_external_execution_contract::runtime_snapshot::LaunchShape>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationConsumerExecutionContext {
    pub worker_ref: String,
    pub product_declaration_id: String,
    pub environment_ref: String,
    pub worker_execution_ref: String,
    pub environment_binding: String,
}

/// Same-generation signed definition coordinates, before source capture and
/// product selection. This is not an admitted Worker closure or a claim grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationConsumerDefinitionIdentity {
    pub bundle_generation_identity: String,
    pub worker: ProductQualificationBundleDefinitionIdentity,
    pub environment: ProductQualificationBundleDefinitionIdentity,
    pub worker_execution: ProductQualificationBundleDefinitionIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationBundleDefinitionIdentity {
    pub canonical_ref: String,
    pub raw_content_digest: String,
    pub effective_definition_digest: String,
    pub publisher_fingerprint: String,
}

impl ProductQualificationBundleDefinitionIdentity {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref("consumer Bundle definition", &self.canonical_ref)?;
        validate_hash("consumer Bundle source", &self.raw_content_digest)?;
        validate_hash(
            "consumer Bundle effective definition",
            &self.effective_definition_digest,
        )?;
        validate_hash("consumer Bundle publisher", &self.publisher_fingerprint)
    }
}

impl ProductQualificationConsumerDefinitionIdentity {
    pub fn validate_for(
        &self,
        context: &ProductQualificationConsumerExecutionContext,
    ) -> anyhow::Result<()> {
        context.validate()?;
        exact_coordinate(
            "consumer Bundle generation",
            &self.bundle_generation_identity,
        )?;
        self.worker.validate()?;
        self.environment.validate()?;
        self.worker_execution.validate()?;
        if self.worker.canonical_ref != context.worker_ref
            || self.environment.canonical_ref != context.environment_ref
            || self.worker_execution.canonical_ref != context.worker_execution_ref
        {
            bail!("consumer definitions differ from the signed context");
        }
        Ok(())
    }
}

/// Independently admitted content that a direct verifier must exercise.
/// This is a retained launch input, not a runnable Worker or qualification
/// claim. The daemon still has to join it to the product witness, signed
/// recipe, applied target and settled scoped observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationConsumerContentIdentity {
    /// Admission-derived use. Local-only consumers explicitly retain null.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub qualification_use:
        Option<crate::external_execution::admission::ExternalCandidateQualificationUse>,
    pub definitions: ProductQualificationConsumerDefinitionIdentity,
    pub declaration_authority: QualificationConsumerDeclarationAuthority,
    pub worker_source: EffectiveSourceClosureProjection,
    pub worker_profile_hash: String,
    pub worker_preselection_effective_definition_digest: String,
    pub worker_literals: ExternalContentRealizationSet,
    pub runtime_realization: crate::objects::ExternalContentRealization,
    pub environment_realized_effective_definition_digest: String,
    pub environment_realizations: ExternalContentRealizationSet,
    pub executable_search: Vec<ExecutableSearchPathEntry>,
    pub process_environment: BTreeMap<String, SessionProcessEnvironmentValue>,
    pub runtime_member: ProductQualificationConsumerRuntimeMemberIdentity,
}

/// A consumer content identity with the generation identity removed. The
/// generation identity is an operational cache identity of one node (it
/// hashes local bundle roots and caches), not signed content, so comparisons
/// between nodes omit it; local admission keeps the whole identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableConsumerContentIdentity {
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub qualification_use:
        Option<crate::external_execution::admission::ExternalCandidateQualificationUse>,
    pub definitions: PortableConsumerDefinitionIdentity,
    pub declaration_authority: QualificationConsumerDeclarationAuthority,
    pub worker_source: EffectiveSourceClosureProjection,
    pub worker_profile_hash: String,
    pub worker_preselection_effective_definition_digest: String,
    pub worker_literals: ExternalContentRealizationSet,
    pub runtime_realization: crate::objects::ExternalContentRealization,
    pub environment_realized_effective_definition_digest: String,
    pub environment_realizations: ExternalContentRealizationSet,
    pub executable_search: Vec<ExecutableSearchPathEntry>,
    pub process_environment: BTreeMap<String, SessionProcessEnvironmentValue>,
    pub runtime_member: ProductQualificationConsumerRuntimeMemberIdentity,
}

/// Signed definition coordinates of a consumer, without the node-local
/// bundle generation identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableConsumerDefinitionIdentity {
    pub worker: ProductQualificationBundleDefinitionIdentity,
    pub environment: ProductQualificationBundleDefinitionIdentity,
    pub worker_execution: ProductQualificationBundleDefinitionIdentity,
}

impl PortableConsumerContentIdentity {
    /// Digest of the portable identity, comparable across nodes.
    pub fn digest(&self) -> anyhow::Result<String> {
        canonical_value_digest(&serde_json::json!({
            "domain": "ryeos.portable-consumer-content-identity.v1",
            "identity": serde_json::to_value(self)?,
        }))
    }
}

/// Source-specific signed declaration selection. Authentication belongs to
/// admission; this retained value cannot grant qualification by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QualificationConsumerDeclarationAuthority {
    CapturedProduct {
        relationship_definition: ProductQualificationBundleDefinitionIdentity,
    },
    ActivatedContent {
        activation_definition: ProductQualificationBundleDefinitionIdentity,
        declaration_id: String,
        allowance: super::super::qualification_allowance::ContentQualificationAllowance,
    },
}

impl QualificationConsumerDeclarationAuthority {
    pub fn captured_relationship(
        &self,
    ) -> anyhow::Result<&ProductQualificationBundleDefinitionIdentity> {
        match self {
            Self::CapturedProduct {
                relationship_definition,
            } => Ok(relationship_definition),
            Self::ActivatedContent { .. } => {
                bail!("activated consumer authority is not a product relationship")
            }
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        let definition = match self {
            Self::CapturedProduct {
                relationship_definition,
            } => relationship_definition,
            Self::ActivatedContent {
                activation_definition,
                declaration_id,
                allowance,
            } => {
                validate_name(declaration_id)?;
                allowance.validate()?;
                if activation_definition.canonical_ref != allowance.activation_ref {
                    bail!("consumer activation definition differs from its allowance");
                }
                activation_definition
            }
        };
        definition.validate()?;
        if !definition.canonical_ref.starts_with("config:") {
            bail!("qualification declaration authority must be a Config");
        }
        Ok(())
    }
}

/// Exact product member selected by both the signed consumer runtime route
/// and every signed direct-probe recipe. The product manifest remains the
/// separate subject authority owned by the launch purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationConsumerRuntimeMemberIdentity {
    pub product_declaration_id: String,
    pub relative_path: String,
    pub executable_sha256: String,
}

impl ProductQualificationConsumerRuntimeMemberIdentity {
    pub fn validate_for(
        &self,
        context: &ProductQualificationConsumerExecutionContext,
    ) -> anyhow::Result<()> {
        validate_name(&self.product_declaration_id)?;
        if self.product_declaration_id != context.product_declaration_id {
            bail!("qualification runtime member selects a different product");
        }
        crate::objects::validate_canonical_project_relative_path(&self.relative_path)?;
        validate_hash(
            "qualification runtime member executable",
            &self.executable_sha256,
        )
    }
}

impl ProductQualificationConsumerContentIdentity {
    /// The identity without the node-local generation identity, for
    /// comparisons between nodes. Everything else is kept exactly.
    pub fn portable(&self) -> PortableConsumerContentIdentity {
        let Self {
            qualification_use,
            definitions,
            declaration_authority,
            worker_source,
            worker_profile_hash,
            worker_preselection_effective_definition_digest,
            worker_literals,
            runtime_realization,
            environment_realized_effective_definition_digest,
            environment_realizations,
            executable_search,
            process_environment,
            runtime_member,
        } = self;
        let ProductQualificationConsumerDefinitionIdentity {
            bundle_generation_identity: _,
            worker,
            environment,
            worker_execution,
        } = definitions;
        PortableConsumerContentIdentity {
            qualification_use: qualification_use.clone(),
            definitions: PortableConsumerDefinitionIdentity {
                worker: worker.clone(),
                environment: environment.clone(),
                worker_execution: worker_execution.clone(),
            },
            declaration_authority: declaration_authority.clone(),
            worker_source: worker_source.clone(),
            worker_profile_hash: worker_profile_hash.clone(),
            worker_preselection_effective_definition_digest:
                worker_preselection_effective_definition_digest.clone(),
            worker_literals: worker_literals.clone(),
            runtime_realization: runtime_realization.clone(),
            environment_realized_effective_definition_digest:
                environment_realized_effective_definition_digest.clone(),
            environment_realizations: environment_realizations.clone(),
            executable_search: executable_search.clone(),
            process_environment: process_environment.clone(),
            runtime_member: runtime_member.clone(),
        }
    }

    pub fn validate_for(
        &self,
        context: &ProductQualificationConsumerExecutionContext,
        definitions: &ProductQualificationConsumerDefinitionIdentity,
    ) -> anyhow::Result<()> {
        self.definitions.validate_for(context)?;
        if &self.definitions != definitions {
            bail!("qualification consumer content differs from retained definitions");
        }
        self.declaration_authority.validate()?;
        self.worker_source.validate()?;
        for (label, hash) in [
            ("qualification Worker profile", &self.worker_profile_hash),
            (
                "qualification Worker preselection",
                &self.worker_preselection_effective_definition_digest,
            ),
            (
                "qualification environment realization",
                &self.environment_realized_effective_definition_digest,
            ),
        ] {
            validate_hash(label, hash)?;
        }
        self.worker_literals.validate()?;
        ExternalContentRealizationSet::new(vec![self.runtime_realization.clone()])?;
        if self.runtime_realization.id != context.product_declaration_id
            || self.runtime_realization.mode != ExternalContentMode::Pinned
        {
            bail!("qualification runtime realization differs from its subject declaration");
        }
        self.environment_realizations.validate()?;
        if self.worker_literals.is_empty()
            || self.environment_realizations.is_empty()
            || self
                .worker_literals
                .iter()
                .chain(self.environment_realizations.iter())
                .any(|realized| realized.mode != ExternalContentMode::Pinned)
        {
            bail!("qualification consumer content requires exact pinned realizations");
        }
        // The subject is one separately authenticated runtime realization for
        // either declaration authority. It cannot also be a Worker literal.
        let mut realization_ids = BTreeSet::from([context.product_declaration_id.as_str()]);
        if let QualificationConsumerDeclarationAuthority::ActivatedContent {
            declaration_id, ..
        } = &self.declaration_authority
            && declaration_id != &context.product_declaration_id
        {
            bail!("activated qualification declaration differs from runtime subject");
        }
        for realized in self
            .worker_literals
            .iter()
            .chain(self.environment_realizations.iter())
        {
            if !realization_ids.insert(realized.id.as_str()) {
                bail!("qualification consumer content has overlapping realization identities");
            }
        }
        if self.executable_search.is_empty() {
            bail!("qualification consumer executable search is absent");
        }
        for entry in &self.executable_search {
            entry.validate()?;
            if !self
                .environment_realizations
                .iter()
                .any(|realized| realized.id == entry.realization_id)
            {
                bail!("qualification executable search differs from environment realizations");
            }
        }
        validate_session_process_environment(&self.process_environment)?;
        crate::external_execution::admission::ensure_no_delivered_secrets(
            &self.process_environment,
        )?;
        for value in self.process_environment.values() {
            if let SessionProcessEnvironmentValue::RealizationPath { realization_id, .. } = value
                && !realization_ids.contains(realization_id.as_str())
            {
                bail!("qualification process environment names an unadmitted realization");
            }
        }
        self.runtime_member.validate_for(context)?;
        let realizations = ExternalContentRealizationSet::new(
            self.worker_literals
                .iter()
                .chain(self.environment_realizations.iter())
                .chain(std::iter::once(&self.runtime_realization))
                .cloned()
                .collect(),
        )?;
        if let Some(qualified_use) = &self.qualification_use {
            qualified_use.validate()?;
            if qualified_use.profile_hash != self.worker_profile_hash
                || qualified_use.source_binding_hash != self.worker_source.binding_hash
                || qualified_use.source_content_manifest_hash != self.worker_source.content_manifest_hash
                || qualified_use.execution_environment_digest != crate::external_execution::admission::ExternalCandidateQualificationUse::admitted_execution_environment_digest(
                    &realizations, &self.executable_search, &self.process_environment,
                )?
            {
                bail!("retained qualification use differs from admitted consumer content");
            }
        }
        bounded(
            self,
            MAX_PRODUCT_QUALIFICATION_CONSUMER_CONTENT_BYTES,
            "qualification consumer content",
        )
    }
}

impl ProductQualificationConsumerExecutionContext {
    pub fn validate(&self) -> anyhow::Result<()> {
        for (label, reference, kind) in [
            ("qualification consumer worker", &self.worker_ref, "worker:"),
            (
                "qualification consumer environment",
                &self.environment_ref,
                "config:",
            ),
            (
                "qualification consumer worker execution",
                &self.worker_execution_ref,
                "worker_execution:",
            ),
        ] {
            validate_canonical_unsuffixed_ref(label, reference)?;
            if !reference.starts_with(kind) {
                bail!("{label} must be a {kind} ref");
            }
        }
        validate_name(&self.product_declaration_id)?;
        validate_name(&self.environment_binding)
    }

    pub fn validate_relationship_consumer(
        &self,
        consumer: &ProductRelationshipConsumer,
    ) -> anyhow::Result<()> {
        self.validate()?;
        consumer.validate()?;
        if self.worker_ref != consumer.canonical_ref
            || self.product_declaration_id != consumer.declaration_id
        {
            bail!("qualification consumer context differs from signed product relationship");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationProducerScenario {
    /// The producer recipe a scenario re-runs. A remote probe scenario has no
    /// producer: it exercises an already captured subject, so absence is
    /// valid only together with `remote_probe_input`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_ref: Option<String>,
    /// An independent semantic verifier for the remote occurrence. Absence
    /// selects no remote verifier; the producer target is never a fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_verifier: Option<ProductQualificationRemoteVerifierSelection>,
    /// Signed, bounded session setup and turn Request bodies for the qualification Worker.
    /// Absence is valid for scenarios that do not use the local Worker; the
    /// Q command owner must require this for its exact selected scenario.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_worker_request: Option<ProductQualificationConsumerWorkerRequest>,
    /// Signed, bounded opaque input for a remote verifier that runs without a
    /// Worker consumer. The mechanism retains and digests it verbatim and
    /// never interprets it. Exclusive with `consumer_worker_request`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_probe_input: Option<Value>,
    /// The launch shape a scenario requires of its qualified occurrence.
    /// Required with `remote_verifier`; a local recipe scenario may declare
    /// one too, and its proof then retains it as declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_shape: Option<ryeos_external_execution_contract::runtime_snapshot::LaunchShape>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationConsumerWorkerRequest {
    pub schema: String,
    /// Explicit instance selection, never a default or credential bytes.
    /// Null is valid data; launch admission checks the accepted environment.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub credential_profile_id: Option<String>,
    /// Signed finite fixture data only; null preserves the no-fixture lane.
    /// Native mount/capture admission and claim interpretation remain separate.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub fixture: Option<ryeos_external_execution_contract::qualification_fixture::QFixtureContract>,
    /// Fixed original-controller custody selection; provider syntax is external.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub controller_canary: Option<
        crate::external_execution::qualification_controller_canary::QControllerCanaryContract,
    >,
    #[serde(deserialize_with = "Value::deserialize")]
    pub session_setup: Value,
    #[serde(deserialize_with = "Value::deserialize")]
    pub body: Value,
}

impl ProductQualificationConsumerWorkerRequest {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != PRODUCT_QUALIFICATION_CONSUMER_WORKER_REQUEST_SCHEMA {
            bail!("unsupported qualification Worker request schema");
        }
        if let Some(profile) = &self.credential_profile_id
            && (profile.is_empty()
                || profile.len() > 256
                || profile.trim() != profile
                || profile.chars().any(char::is_control))
        {
            bail!("qualification Worker credential profile ID is not canonical and bounded");
        }
        if let Some(fixture) = &self.fixture {
            fixture.validate()?;
        }
        bounded_object(&self.session_setup, "qualification Worker session setup")?;
        bounded_object(&self.body, "qualification Worker request body")?;
        bounded(
            &serde_json::json!({"session_setup": self.session_setup, "body": self.body}),
            MAX_PROBE_VALUE_BYTES,
            "qualification Worker combined requests",
        )?;
        if canonical_value_digest(&self.session_setup)? == canonical_value_digest(&self.body)? {
            bail!("qualification Worker setup and turn requests must have distinct digests");
        }
        Ok(())
    }

    /// Verify retained selected-adapter byte commitments, without interpreting
    /// provider syntax or treating deserialized data as original custody.
    pub fn bound_controller_canary_body(
        &self,
        binding: Option<
            &crate::external_execution::qualification_controller_canary::QControllerCanaryBinding,
        >,
    ) -> anyhow::Result<Value> {
        self.validate()?;
        let body = match (self.controller_canary, binding) {
            (None, None) => self.body.clone(),
            (Some(_), Some(binding)) => binding.require_bound_body(&self.body)?,
            _ => bail!("Q canary binding presence differs from signed request"),
        };
        bounded(
            &serde_json::json!({"session_setup":self.session_setup,"body":body}),
            MAX_PROBE_VALUE_BYTES,
            "qualification Worker combined bound requests",
        )?;
        if canonical_value_digest(&self.session_setup)? == canonical_value_digest(&body)? {
            bail!("qualification Worker setup and actual turn must have distinct digests");
        }
        Ok(body)
    }
}

/// Signed executable selection, not a caller path or executable permission.
/// Admission still captures the exact payload and source proof and compares
/// its hash with the protected node selection before any remote contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationRemoteVerifierSelection {
    pub binary_ref: String,
    pub guest_target_triple: String,
    /// Extra executables shipped beside the verifier in its delivery archive:
    /// archive member name to a `bin:` ref in the verifier's own Bundle. The
    /// map is committed by the source digest.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub archive_members: BTreeMap<String, String>,
}

pub const MAX_REMOTE_VERIFIER_ARCHIVE_MEMBERS: usize = 8;

impl ProductQualificationRemoteVerifierSelection {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref("remote qualification verifier", &self.binary_ref)?;
        if !self.binary_ref.starts_with("bin:") {
            bail!("remote qualification verifier must be a Bundle binary ref");
        }
        let (_, binary_name) = self
            .binary_ref
            .strip_prefix("bin:")
            .and_then(|path| path.split_once('/'))
            .context("remote qualification verifier requires an explicit Bundle namespace")?;
        if binary_name.is_empty()
            || binary_name.contains('/')
            || binary_name.starts_with('.')
            || binary_name.contains("..")
        {
            bail!("remote qualification verifier must name one Bundle executor member");
        }
        if self.guest_target_triple.is_empty()
            || self.guest_target_triple.len() > 128
            || !self.guest_target_triple.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
        {
            bail!("remote qualification verifier target is not a bounded executor segment");
        }
        self.validate_archive_members()
    }

    fn validate_archive_members(&self) -> anyhow::Result<()> {
        if self.archive_members.len() > MAX_REMOTE_VERIFIER_ARCHIVE_MEMBERS {
            bail!("remote qualification verifier archive member count exceeds bound");
        }
        let own_bundle = self
            .binary_ref
            .strip_prefix("bin:")
            .and_then(|path| path.split_once('/'))
            .map(|(bundle, _)| bundle);
        for (name, binary_ref) in &self.archive_members {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            {
                bail!("remote qualification verifier archive member name is not canonical");
            }
            if name == ryeos_external_execution_contract::restored_runtime_measurement::CONSUMER_VERIFIER_REMOTE_NAME
                || name == ryeos_external_execution_contract::restored_runtime_measurement::CONSUMER_INPUT_RECORD_NAME
            {
                bail!("remote qualification verifier archive member collides with a reserved member");
            }
            let (bundle, member) = Self::split_member_ref(binary_ref)?;
            if Some(bundle) != own_bundle {
                bail!(
                    "remote qualification verifier archive member must belong to the verifier Bundle"
                );
            }
            if member.is_empty()
                || member.contains('/')
                || member.starts_with('.')
                || member.contains("..")
            {
                bail!(
                    "remote qualification verifier archive member must name one Bundle executor member"
                );
            }
        }
        Ok(())
    }

    fn split_member_ref(binary_ref: &str) -> anyhow::Result<(&str, &str)> {
        validate_canonical_unsuffixed_ref(
            "remote qualification verifier archive member",
            binary_ref,
        )?;
        binary_ref
            .strip_prefix("bin:")
            .and_then(|path| path.split_once('/'))
            .context("remote qualification verifier archive member must be a namespaced Bundle binary ref")
    }

    /// Bundle payload ref of one named archive member, resolved for the same
    /// guest target as the verifier itself.
    pub fn archive_member_payload_ref(&self, member: &str) -> anyhow::Result<String> {
        self.validate()?;
        let binary_ref = self
            .archive_members
            .get(member)
            .context("remote qualification verifier has no such archive member")?;
        let (_, name) = Self::split_member_ref(binary_ref)?;
        Ok(format!("bin/{}/{}", self.guest_target_triple, name))
    }

    /// The registered Bundle root is admitted independently; its executor
    /// resolver consumes a target/member ref relative to that exact root.
    pub fn bundle_payload_ref(&self) -> anyhow::Result<String> {
        self.validate()?;
        let (_, binary_name) = self
            .binary_ref
            .strip_prefix("bin:")
            .and_then(|path| path.split_once('/'))
            .context("remote qualification verifier has no Bundle executor member")?;
        Ok(format!("bin/{}/{}", self.guest_target_triple, binary_name))
    }
}

impl ProductQualificationProducerScenario {
    pub fn validate(&self) -> anyhow::Result<()> {
        match (
            &self.recipe_ref,
            &self.remote_probe_input,
            &self.consumer_worker_request,
        ) {
            (None, Some(_), None) => {
                if self.remote_verifier.is_none() {
                    bail!("qualification remote probe scenario has no remote verifier");
                }
            }
            (Some(_), None, _) => {}
            (None, None, _) => bail!("qualification scenario has no producer recipe"),
            (None, Some(_), Some(_)) => {
                bail!("qualification probe scenario cannot carry a Worker request")
            }
            (Some(_), Some(_), _) => {
                bail!("qualification probe scenario cannot carry a producer recipe")
            }
        }
        if let Some(recipe_ref) = &self.recipe_ref {
            validate_canonical_unsuffixed_ref("qualification producer recipe", recipe_ref)?;
            if !recipe_ref.starts_with("config:") {
                bail!("qualification producer recipe must be a Config ref");
            }
        }
        if let Some(input) = &self.remote_probe_input {
            bounded_object(input, "qualification remote probe input")?;
        }
        match (&self.remote_verifier, &self.launch_shape) {
            (Some(_), Some(shape)) => shape.validate()?,
            (None, None) => {}
            (Some(_), None) => {
                bail!("qualification remote verifier scenario declares no launch shape")
            }
            (None, Some(shape)) => shape.validate()?,
        }
        if let Some(verifier) = &self.remote_verifier {
            verifier.validate()?;
            if let Some(recipe_ref) = &self.recipe_ref {
                let recipe_bundle = recipe_ref
                    .strip_prefix("config:")
                    .and_then(|path| path.split_once('/'))
                    .map(|(bundle, _)| bundle);
                let verifier_bundle = verifier
                    .binary_ref
                    .strip_prefix("bin:")
                    .and_then(|path| path.split_once('/'))
                    .map(|(bundle, _)| bundle);
                if recipe_bundle.is_none() || recipe_bundle != verifier_bundle {
                    bail!("remote verifier must belong to its signed scenario recipe Bundle");
                }
            }
        }
        if let Some(request) = &self.consumer_worker_request {
            request.validate()?;
        }
        Ok(())
    }

    /// Commits the independently selected guest verifier as well as the
    /// retained target recipe. A recipe-only digest cannot protect a changed
    /// verifier selection under an otherwise identical scenario name. A
    /// probe scenario has no producer: its source must be absent, and the
    /// probe input is committed instead. Absent recipe is distinct from any
    /// string value.
    pub fn remote_verifier_source_digest(
        &self,
        source: Option<&ProductProducerRecipeSourceIdentity>,
    ) -> anyhow::Result<String> {
        self.validate()?;
        let verifier = self
            .remote_verifier
            .as_ref()
            .context("qualification scenario has no remote verifier")?;
        verifier.validate()?;
        match (&self.recipe_ref, source) {
            (Some(recipe_ref), Some(source)) => {
                source.validate()?;
                if &source.canonical_ref != recipe_ref {
                    bail!("remote verifier source differs from signed scenario recipe");
                }
            }
            (None, None) => {}
            _ => bail!("remote verifier producer source differs from signed scenario shape"),
        }
        // Only the signed-content projection of the producer source is
        // committed: the Bundle generation identity is process-local, and
        // this digest is pinned by an operator in one daemon process and
        // re-derived in a later one.
        // This source identity covers the selected verifier, its archive
        // members, the recipe and the probe input. The full signed policy and
        // accepted purpose separately commit the optional Worker Request.
        canonical_value_digest(&serde_json::json!({
            "domain": "ryeos.remote-consumer-verifier-source.v4",
            "scenario": {
                "recipe_ref": self.recipe_ref,
                "remote_verifier": verifier,
                "remote_probe_input": self.remote_probe_input,
                "launch_shape": self.launch_shape,
            },
            "producer_source": source.map(ProductProducerRecipeSourceIdentity::content_identity),
        }))
    }
}

impl ProductQualificationPolicy {
    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        bounded(
            value,
            MAX_PRODUCT_QUALIFICATION_POLICY_BYTES,
            "qualification policy",
        )?;
        let policy: Self =
            serde_json::from_value(value.clone()).context("decode qualification policy")?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != PRODUCT_QUALIFICATION_POLICY_SCHEMA {
            bail!("unsupported product qualification policy schema");
        }
        validate_canonical_unsuffixed_ref("qualification verifier", &self.verifier_ref)?;
        validate_name(&self.subject_declaration_id)?;
        validate_claims(&self.allowed_claims)?;
        bounded_object(
            &self.verifier_parameters,
            "qualification verifier parameters",
        )?;
        if let Some(context) = &self.consumer_execution_context {
            context.validate()?;
        }
        match (
            &self.consumer_execution_context,
            &self.minimum_verifier_process_settlement,
        ) {
            (None, Some(_)) | (Some(_), None) => {}
            (None, None) => {
                bail!(
                    "qualification policy without a consumer context requires a minimum verifier settlement"
                )
            }
            (Some(_), Some(_)) => {
                bail!(
                    "qualification policy with a consumer context takes its verifier settlement from the selected protocol and names no minimum"
                )
            }
        }
        if let Some(shape) = &self.launch_shape {
            shape.validate()?;
        }
        if self.producer_scenarios.len() > MAX_PRODUCT_QUALIFICATION_PRODUCER_SCENARIOS {
            bail!("qualification producer scenario count exceeds bound");
        }
        for (name, scenario) in &self.producer_scenarios {
            validate_name(name)?;
            scenario.validate()?;
            if scenario.remote_verifier.is_some() {
                match (
                    &self.consumer_execution_context,
                    &scenario.remote_probe_input,
                    &scenario.consumer_worker_request,
                ) {
                    (None, Some(_), None) | (Some(_), None, Some(_)) => {}
                    (None, _, _) => {
                        bail!(
                            "qualification remote scenario without a consumer context requires a probe input"
                        )
                    }
                    (Some(_), _, _) => {
                        bail!(
                            "qualification remote scenario with a consumer context requires a Worker request"
                        )
                    }
                }
            } else if scenario.remote_probe_input.is_some() {
                bail!("qualification probe input requires a remote verifier");
            }
        }
        bounded(
            self,
            MAX_PRODUCT_QUALIFICATION_POLICY_BYTES,
            "qualification policy",
        )
    }

    /// The launch shape a qualification run under this policy retains. A
    /// remote consumer attempt keeps the shape it ran under, which its signed
    /// scenario must declare (`Verified`); any other run keeps the shape its
    /// scoped scenario or the policy declares (`Declared`), or none.
    pub fn retained_launch_shape_for(
        &self,
        subordinate: Option<&ProductQualificationSubordinateAttemptProof>,
    ) -> anyhow::Result<Option<ProductQualificationRetainedLaunchShape>> {
        use ryeos_external_execution_contract::restored_runtime_measurement::RemoteVerificationPurpose;
        let declared = |shape: ryeos_external_execution_contract::runtime_snapshot::LaunchShape| {
            ProductQualificationRetainedLaunchShape {
                shape,
                basis: ProductQualificationLaunchShapeBasis::Declared,
            }
        };
        Ok(match subordinate {
            Some(ProductQualificationSubordinateAttemptProof::RemoteConsumer { proof }) => {
                let RemoteVerificationPurpose::ConsumerRuntime {
                    coordinate,
                    launch_shape,
                    ..
                } = &proof.intent.purpose
                else {
                    bail!("remote qualification proof has no consumer coordinate");
                };
                let scenario = self
                    .producer_scenarios
                    .get(&coordinate.scenario_id)
                    .context("remote qualification proof has no signed producer scenario")?;
                if scenario.launch_shape.as_ref() != Some(launch_shape) {
                    bail!(
                        "remote qualification attempt ran under a shape its signed scenario does not declare"
                    );
                }
                Some(ProductQualificationRetainedLaunchShape {
                    shape: launch_shape.clone(),
                    basis: ProductQualificationLaunchShapeBasis::Verified,
                })
            }
            Some(ProductQualificationSubordinateAttemptProof::ScopedProducer { proof }) => self
                .producer_scenarios
                .get(&proof.scenario_id)
                .and_then(|scenario| scenario.launch_shape.clone())
                .or_else(|| self.launch_shape.clone())
                .map(declared),
            None => self.launch_shape.clone().map(declared),
        })
    }

    pub fn admitted_parameters_digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        // Same canonical projection as SealedRootExecutionRequest; no second
        // parameter identity and no dynamic caller additions to signed inputs.
        canonical_value_digest(&self.verifier_parameters)
    }
}

/// Retained identity of the signed policy selected by the authorized owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationPolicySource {
    pub canonical_ref: String,
    pub raw_content_digest: String,
    pub effective_definition_digest: String,
    pub publisher_fingerprint: String,
    pub policy: ProductQualificationPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductProducerRecipeSourceIdentity {
    pub bundle_generation_identity: String,
    pub canonical_ref: String,
    pub raw_content_digest: String,
    pub effective_definition_digest: String,
    pub publisher_fingerprint: String,
    pub recipe_digest: String,
}

/// The part of a producer recipe source that is determined by signed
/// content alone. Unlike the full identity it carries no process-local
/// Bundle generation, so it is stable across daemon restarts and may be
/// committed in digests that are persisted and recomputed later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProductProducerRecipeContentIdentity<'a> {
    pub canonical_ref: &'a str,
    pub raw_content_digest: &'a str,
    pub effective_definition_digest: &'a str,
    pub publisher_fingerprint: &'a str,
    pub recipe_digest: &'a str,
}

impl ProductProducerRecipeSourceIdentity {
    /// Projection onto signed-content identity, omitting the process-local
    /// Bundle generation identity.
    pub fn content_identity(&self) -> ProductProducerRecipeContentIdentity<'_> {
        ProductProducerRecipeContentIdentity {
            canonical_ref: &self.canonical_ref,
            raw_content_digest: &self.raw_content_digest,
            effective_definition_digest: &self.effective_definition_digest,
            publisher_fingerprint: &self.publisher_fingerprint,
            recipe_digest: &self.recipe_digest,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        exact_coordinate(
            "producer recipe Bundle generation",
            &self.bundle_generation_identity,
        )?;
        validate_canonical_unsuffixed_ref("producer recipe", &self.canonical_ref)?;
        if !self.canonical_ref.starts_with("config:") {
            bail!("producer recipe source must be a Config");
        }
        validate_hash("producer recipe source", &self.raw_content_digest)?;
        validate_hash(
            "producer recipe definition",
            &self.effective_definition_digest,
        )?;
        validate_hash("producer recipe publisher", &self.publisher_fingerprint)?;
        validate_hash("producer recipe contents", &self.recipe_digest)
    }
}

impl ProductQualificationPolicySource {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref("qualification policy", &self.canonical_ref)?;
        if !self.canonical_ref.starts_with("config:") {
            bail!("product qualification policy must be a Config");
        }
        validate_hash("qualification policy source", &self.raw_content_digest)?;
        validate_hash(
            "qualification policy definition",
            &self.effective_definition_digest,
        )?;
        validate_hash(
            "qualification policy publisher",
            &self.publisher_fingerprint,
        )?;
        self.policy.validate()
    }
}

/// Affirmative finite claims over the exact post-capture subject. Merely
/// exiting successfully does not produce this result. Probe evidence remains
/// bounded opaque ecosystem data and cannot choose policy or verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationResult {
    pub schema: String,
    pub subject_manifest_hash: String,
    pub claims: Vec<String>,
    pub probe_evidence: Value,
}

impl ProductQualificationResult {
    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        bounded(
            value,
            MAX_PRODUCT_QUALIFICATION_RESULT_BYTES,
            "qualification result",
        )?;
        let result: Self =
            serde_json::from_value(value.clone()).context("decode qualification result")?;
        result.validate()?;
        Ok(result)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != PRODUCT_QUALIFICATION_RESULT_SCHEMA {
            bail!("unsupported product qualification result schema");
        }
        validate_hash("qualified product subject", &self.subject_manifest_hash)?;
        validate_claims(&self.claims)?;
        bounded_object(&self.probe_evidence, "qualification probe evidence")?;
        bounded(
            self,
            MAX_PRODUCT_QUALIFICATION_RESULT_BYTES,
            "qualification result",
        )
    }

    pub fn digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        canonical_value_digest(&serde_json::to_value(self)?)
    }

    /// A result reference is structural data, not proof of Q execution.
    pub fn q_transcript_manifest_hash(&self) -> anyhow::Result<&str> {
        let hash = self
            .probe_evidence
            .get("qualification_worker_transcript_manifest_hash")
            .and_then(Value::as_str)
            .context("qualification result has no Q transcript manifest reference")?;
        validate_hash("qualification result Q transcript manifest", hash)?;
        Ok(hash)
    }

    pub fn validate_claims_for(
        &self,
        policy: &ProductQualificationPolicy,
        required: &[String],
    ) -> anyhow::Result<()> {
        self.validate()?;
        policy.validate()?;
        // This checks signed claim vocabulary only. Execution authentication
        // belongs to the complete evidence and its admitting application.
        validate_claims_allow_empty(required)?;
        if self
            .claims
            .iter()
            .any(|claim| policy.allowed_claims.binary_search(claim).is_err())
            || required
                .iter()
                .any(|claim| self.claims.binary_search(claim).is_err())
        {
            return Err(QualificationRefused::policy_denied(
                "qualification claims exceed the signed allowance or omit a required claim",
            ));
        }
        Ok(())
    }
}

/// Daemon-projected facts from an actual admitted verifier and its exact
/// successful terminal. The substrate identity comes from its admitted
/// execution realization, never host discovery or caller environment metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationVerifier {
    pub chain_root_id: String,
    pub thread_id: String,
    pub admitted_launch_capsule_hash: String,
    pub canonical_ref: String,
    pub effective_definition_digest: String,
    pub exact_program_hash: String,
    pub admitted_parameters_digest: String,
    pub launch_authority_digest: String,
    pub execution_realization_hash: String,
    /// Executable, protocol and runtime identity, not just the item's D2.
    pub artifact_identity: AdmittedLaunchArtifactIdentity,
    /// Existing normalized direct-plan execution context, not a source root
    /// or permission to read a historical project. Managed verifiers use null.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub admitted_project_root: Option<std::path::PathBuf>,
    pub substrate_identity_hash: String,
    pub subject_declaration_id: String,
    pub subject_manifest_hash: String,
    pub terminal_snapshot_hash: String,
    /// Daemon-authored signed-terminal bridge to an exact settled process
    /// attempt. Direct subprocess verifiers require it; managed roots have
    /// no direct subprocess and use their independently proved participants.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub process_settlement_witness_digest: Option<String>,
    /// Explicit strength of the signed process-settlement witness. A direct
    /// verifier has exactly one; managed roots have none and prove direct
    /// participants independently.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub process_settlement_authority: Option<VerifierProcessSettlementAuthority>,
    pub result_digest: String,
}

impl ProductQualificationVerifier {
    pub fn validate(&self) -> anyhow::Result<()> {
        self.artifact_identity.validate()?;
        if let Some(root) = &self.admitted_project_root
            && (root.as_os_str()
                != std::ffi::OsStr::new(crate::objects::ADMITTED_DIRECT_PROJECT_ROOT)
                || !matches!(
                    &self.artifact_identity,
                    AdmittedLaunchArtifactIdentity::DirectItemExecutor { .. }
                ))
        {
            bail!("qualification verifier has no canonical direct execution root context");
        }
        for (label, value) in [
            ("verifier chain root", &self.chain_root_id),
            ("verifier thread", &self.thread_id),
        ] {
            exact_coordinate(label, value)?;
        }
        validate_canonical_unsuffixed_ref("qualification verifier", &self.canonical_ref)?;
        validate_name(&self.subject_declaration_id)?;
        match &self.artifact_identity {
            AdmittedLaunchArtifactIdentity::DirectItemExecutor { .. } => {
                validate_hash(
                    "qualification direct process settlement",
                    self.process_settlement_witness_digest
                        .as_deref()
                        .ok_or_else(|| {
                            anyhow::anyhow!("direct verifier lacks process settlement")
                        })?,
                )?;
                if self.process_settlement_authority.is_none() {
                    bail!("direct verifier lacks typed process settlement authority");
                }
            }
            AdmittedLaunchArtifactIdentity::ManagedRuntime { .. }
                if self.process_settlement_witness_digest.is_some()
                    || self.process_settlement_authority.is_some() =>
            {
                bail!("managed verifier cannot borrow a direct process settlement");
            }
            _ => {}
        }
        for (label, hash) in [
            ("verifier capsule", &self.admitted_launch_capsule_hash),
            (
                "verifier effective definition",
                &self.effective_definition_digest,
            ),
            ("verifier exact program", &self.exact_program_hash),
            ("verifier parameters", &self.admitted_parameters_digest),
            ("verifier launch authority", &self.launch_authority_digest),
            (
                "verifier execution realization",
                &self.execution_realization_hash,
            ),
            (
                "verifier execution substrate",
                &self.substrate_identity_hash,
            ),
            ("verifier admitted subject", &self.subject_manifest_hash),
            ("verifier terminal snapshot", &self.terminal_snapshot_hash),
            ("verifier result", &self.result_digest),
        ] {
            validate_hash(label, hash)?;
        }
        Ok(())
    }

    pub fn project_root_from_closure(
        closure: &crate::objects::AdmittedExecutionClosure,
    ) -> anyhow::Result<Option<std::path::PathBuf>> {
        let root = match closure {
            crate::objects::AdmittedExecutionClosure::DirectItemExecutor {
                admitted_project_root,
                ..
            } => admitted_project_root.clone(),
            crate::objects::AdmittedExecutionClosure::ManagedRuntime { .. } => None,
        };
        if root.as_deref().is_some_and(|root| {
            root.as_os_str() != std::ffi::OsStr::new(crate::objects::ADMITTED_DIRECT_PROJECT_ROOT)
        }) {
            bail!("qualification requires the existing normalized direct execution root");
        }
        Ok(root)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationProjectorIdentity {
    pub canonical_ref: String,
    pub descriptor_content_digest: String,
    pub descriptor_signer_fingerprint: String,
    pub binary_content_digest: String,
    pub binary_manifest_digest: String,
    pub binary_signer_fingerprint: String,
}

impl ProductQualificationProjectorIdentity {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref("qualification projector", &self.canonical_ref)?;
        for (label, hash) in [
            ("projector descriptor", &self.descriptor_content_digest),
            (
                "projector descriptor signer",
                &self.descriptor_signer_fingerprint,
            ),
            ("projector binary", &self.binary_content_digest),
            ("projector binary manifest", &self.binary_manifest_digest),
            ("projector binary signer", &self.binary_signer_fingerprint),
        ] {
            validate_hash(label, hash)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationParticipant {
    /// Opaque stable role/occurrence named by the signed projection contract.
    pub call_id: String,
    pub operation_id: String,
    pub request_hash: String,
    pub action_digest: String,
    /// Canonical digest of the exact normalized parent/child realization set.
    /// These are inherited admitted inputs, not forwarded caller selectors.
    pub inherited_realizations_digest: String,
    pub verifier: ProductQualificationVerifier,
}

impl ProductQualificationParticipant {
    fn validate(&self) -> anyhow::Result<()> {
        exact_coordinate("qualification participant call", &self.call_id)?;
        if self.call_id.len() > MAX_PRODUCT_QUALIFICATION_CALL_ID_BYTES {
            bail!("qualification participant call exceeds its byte bound");
        }
        for (label, hash) in [
            ("qualification probe operation", &self.operation_id),
            ("qualification probe request", &self.request_hash),
            ("qualification probe action", &self.action_digest),
            (
                "qualification probe inherited inputs",
                &self.inherited_realizations_digest,
            ),
        ] {
            validate_hash(label, hash)?;
        }
        self.verifier.validate()?;
        Ok(())
    }
}

/// Contract-owned interpretation of the exact executed participant set.
/// State validates mechanical identity and bounds, never a runtime's language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationScopedAttemptProof {
    pub attempt_id: String,
    pub launch_owner_digest: String,
    pub scenario_id: String,
    pub producer_source: ProductProducerRecipeSourceIdentity,
    pub process_identity_digest: String,
    pub scope_allocation_digest: String,
    pub scope_recovery_digest: String,
    pub mount_preparation_digest: String,
    pub natural_empty_receipt_digest: String,
    pub observation_object_hash: String,
    pub recovery_death_evidence_digest: String,
    pub retirement_evidence_digest: String,
    pub callback_method_surface_digest: String,
}

impl ProductQualificationScopedAttemptProof {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.attempt_id.len() != 71
            || !self.attempt_id.starts_with("scoped-")
            || !self.attempt_id[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            bail!("qualification scoped attempt id is not canonical");
        }
        validate_name(&self.scenario_id)?;
        self.producer_source.validate()?;
        for (label, digest) in [
            ("scoped launch owner", &self.launch_owner_digest),
            ("scoped process identity", &self.process_identity_digest),
            ("scoped allocation", &self.scope_allocation_digest),
            ("scoped recovery", &self.scope_recovery_digest),
            ("scoped mount preparation", &self.mount_preparation_digest),
            (
                "scoped natural-empty receipt",
                &self.natural_empty_receipt_digest,
            ),
            ("scoped observation", &self.observation_object_hash),
            (
                "scoped recovery death",
                &self.recovery_death_evidence_digest,
            ),
            ("scoped retirement", &self.retirement_evidence_digest),
            (
                "scoped callback method surface",
                &self.callback_method_surface_digest,
            ),
        ] {
            validate_hash(label, digest)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationRemoteConsumerProof {
    pub launch_owner_digest: String,
    pub consumer_input_blob_hash: String,
    pub intent: ryeos_external_execution_contract::restored_runtime_measurement::RestoredVerifierAttemptIntent,
    pub selection: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerRuntimeVerifierSelection,
    pub observation: ryeos_external_execution_contract::restored_runtime_measurement::ConsumerVerifierAdapterObservation,
    pub termination_intent: ryeos_external_execution_contract::runtime_snapshot::RuntimeSnapshotQualificationTerminationIntent,
    pub terminal_observation: ryeos_external_execution_contract::runtime_snapshot::RuntimeSnapshotQualificationTerminalObservation,
}

impl ProductQualificationRemoteConsumerProof {
    /// Mechanical agreement only. The daemon must corroborate the historical
    /// journals and CAS bytes; the admitted verifier owns protocol semantics.
    pub fn validate_for(&self, root: &ProductQualificationVerifier) -> anyhow::Result<()> {
        use ryeos_external_execution_contract::restored_runtime_measurement::RemoteVerificationPurpose;
        validate_hash("remote verifier launch owner", &self.launch_owner_digest)?;
        validate_hash(
            "remote verifier retained input",
            &self.consumer_input_blob_hash,
        )?;
        let RemoteVerificationPurpose::ConsumerRuntime {
            coordinate,
            nonce_hex,
            guest_runtime_manifest_hash,
            launch_shape,
        } = &self.intent.purpose
        else {
            bail!("remote consumer proof cannot use an owner measurement");
        };
        coordinate.validate()?;
        launch_shape.validate()?;
        self.selection.validate_coordinate(coordinate)?;
        validate_hash("remote consumer nonce", nonce_hex)?;
        validate_hash("remote consumer runtime", guest_runtime_manifest_hash)?;
        validate_hash("remote consumer upload", &self.intent.upload_sha256)?;
        if self.intent.schema
            != ryeos_external_execution_contract::restored_runtime_measurement::RESTORED_VERIFIER_ATTEMPT_SCHEMA
            || self.intent.operation_id != self.intent.derived_operation_id()?
            || self.intent.attempt_deadline_ms <= 0
            || self.intent.upload_bytes == 0
            || self.intent.upload_bytes > self.selection.archive_budget.maximum_framed_bytes
            || self.intent.verifier_artifact_hash != self.selection.verifier_artifact_hash
            || coordinate.accepted_root_id != root.thread_id
            || coordinate.accepted_capsule_hash != root.admitted_launch_capsule_hash
        {
            bail!("remote consumer proof contradicts its accepted root or selection");
        }
        self.observation.validate_for_intent(&self.intent)?;
        let termination = &self.termination_intent;
        validate_hash(
            "remote termination provider spec",
            &termination.provider_spec_digest,
        )?;
        if termination.schema != 1
            || termination.operation_id != termination.derived_operation_id()?
            || termination.qualification_operation_id != self.intent.qualification_operation_id
            || termination.occurrence_id != self.intent.restored_occurrence_id
            || termination.attempt_deadline_ms <= 0
            || termination.owner_principal.is_empty()
            || termination.provider_id.is_empty()
            || self.observation.contact_deadline_exceeded
            || self.terminal_observation.contact_deadline_exceeded
        {
            bail!("remote consumer proof has no exact timely provider termination");
        }
        self.terminal_observation.validate_for(termination)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProductQualificationSubordinateAttemptProof {
    ScopedProducer {
        proof: ProductQualificationScopedAttemptProof,
    },
    RemoteConsumer {
        proof: ProductQualificationRemoteConsumerProof,
    },
}

impl ProductQualificationSubordinateAttemptProof {
    pub fn scoped_producer(&self) -> Option<&ProductQualificationScopedAttemptProof> {
        match self {
            Self::ScopedProducer { proof } => Some(proof),
            Self::RemoteConsumer { .. } => None,
        }
    }
}

/// How a retained launch shape came to be: stated by the signed policy
/// (`Declared`, a local qualification that built nothing under it) or
/// observed and verified equal by an attested remote verifier (`Verified`).
/// Launch compares both the same way; the basis is record, never a claim a
/// declared shape was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductQualificationLaunchShapeBasis {
    Declared,
    Verified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationRetainedLaunchShape {
    pub shape: ryeos_external_execution_contract::runtime_snapshot::LaunchShape,
    pub basis: ProductQualificationLaunchShapeBasis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationExecutionProof {
    /// Declaration owner, distinct from the realization's execution contract.
    pub projection_contract_ref: String,
    pub projection_contract_digest: String,
    pub projector: ProductQualificationProjectorIdentity,
    pub participants: Vec<ProductQualificationParticipant>,
    /// Required nullable and exclusive with managed child participants.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub subordinate_attempt: Option<ProductQualificationSubordinateAttemptProof>,
    /// The launch shape this qualification stands for. Required nullable:
    /// absent only when neither the policy nor the scenario declared one, and
    /// launch refuses such a proof.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub launch_shape: Option<ProductQualificationRetainedLaunchShape>,
}

impl ProductQualificationExecutionProof {
    pub fn validate_for(&self, root: &ProductQualificationVerifier) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref(
            "qualification projection contract",
            &self.projection_contract_ref,
        )?;
        validate_hash(
            "qualification projection contract digest",
            &self.projection_contract_digest,
        )?;
        self.projector.validate()?;
        let (contract_ref, contract_digest) = match &root.artifact_identity {
            AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref,
                runtime_content_hash,
                ..
            } => (runtime_ref, runtime_content_hash),
            AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                protocol_ref,
                protocol_content_hash,
                ..
            } => (protocol_ref, protocol_content_hash),
        };
        if &self.projection_contract_ref != contract_ref
            || &self.projection_contract_digest != contract_digest
        {
            bail!("qualification projection contract contradicts its admitted descriptor owner");
        }
        if self.participants.len() > MAX_PRODUCT_QUALIFICATION_PARTICIPANTS {
            bail!("qualification execution proof exceeds participant bound");
        }
        if let Some(retained) = &self.launch_shape {
            retained.shape.validate()?;
        }
        if let Some(attempt) = &self.subordinate_attempt {
            match attempt {
                ProductQualificationSubordinateAttemptProof::ScopedProducer { proof } => {
                    proof.validate()?
                }
                ProductQualificationSubordinateAttemptProof::RemoteConsumer { proof } => {
                    proof.validate_for(root)?
                }
            }
            if !self.participants.is_empty() {
                bail!("qualification cannot mix subordinate attempt and managed participants");
            }
            if !matches!(
                root.artifact_identity,
                AdmittedLaunchArtifactIdentity::DirectItemExecutor { .. }
            ) {
                bail!("qualification subordinate attempt requires a direct verifier");
            }
        }
        let mut calls = BTreeSet::new();
        let mut operations = BTreeSet::new();
        let mut threads = BTreeSet::from([root.thread_id.as_str()]);
        for participant in &self.participants {
            participant.validate()?;
            if !calls.insert(participant.call_id.as_str())
                || !operations.insert(participant.operation_id.as_str())
                || !threads.insert(participant.verifier.thread_id.as_str())
            {
                bail!("qualification execution proof repeats an occurrence or verifier thread");
            }
        }
        Ok(())
    }
}

/// The holding an origin node ran one qualified process under: the protocol
/// it executed through, the filesystem authority that protocol granted, and
/// the settlement the node observed for the process root. The protocol and
/// the filesystem authority are named by string because this crate cannot name
/// the engine's types; only their shape is checked here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginHolding {
    pub execution_protocol: String,
    pub filesystem_authority: String,
    pub process_settlement_authority: VerifierProcessSettlementAuthority,
}

impl OriginHolding {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_canonical_unsuffixed_ref("origin holding protocol", &self.execution_protocol)?;
        validate_name(&self.filesystem_authority).context("origin holding filesystem authority")?;
        Ok(())
    }
}

/// Origin holdings recorded by a product qualification: the verifier always,
/// and the consumer Worker exactly when the qualification ran one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationOriginHoldings {
    pub verifier: OriginHolding,
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub worker: Option<OriginHolding>,
}

impl ProductQualificationOriginHoldings {
    pub fn validate(&self) -> anyhow::Result<()> {
        self.verifier.validate()?;
        if let Some(worker) = &self.worker {
            worker.validate()?;
        }
        Ok(())
    }
}

impl ProductQualificationEvidence {
    /// The launch shape this qualification retained, with its basis. Absent
    /// when the qualification declared none.
    pub fn retained_launch_shape(&self) -> Option<&ProductQualificationRetainedLaunchShape> {
        self.execution_proof.launch_shape.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductQualificationEvidence {
    pub schema: String,
    pub product_witness_hash: String,
    pub witness_source: ProductWitnessSource,
    pub product_coordinate: ProductCaptureCoordinate,
    pub policy_source: ProductQualificationPolicySource,
    /// Required nullable: copied from the exact owner-bound verifier purpose,
    /// never reconstructed from a later Bundle generation as historical proof.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub consumer_content: Option<ProductQualificationConsumerContentIdentity>,
    /// Required nullable: one portable Q Worker transcript is owned by the
    /// signed qualification only after the app proves its exact local run.
    /// A hash alone grants no claim.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub qualification_worker_transcript_manifest_hash: Option<String>,
    pub verifier: ProductQualificationVerifier,
    /// The holdings the origin node ran the verifier and, for a consumer
    /// qualification, the Worker under. An audit and site-policy fact about
    /// the origin; never compared with the receiving node's own posture.
    pub origin_holdings: ProductQualificationOriginHoldings,
    pub execution_proof: ProductQualificationExecutionProof,
    /// Exact root product selections retained from the admitted verifier.
    /// `None` is the literal-pin lane. Missing is never an alias for null.
    #[serde(deserialize_with = "crate::objects::deserialize_required_nullable")]
    pub verifier_root_selections: Option<ResolvedExternalProductSelections>,
    pub result: ProductQualificationResult,
}

impl ProductQualificationEvidence {
    pub fn from_value(value: &Value) -> anyhow::Result<Self> {
        bounded(
            value,
            MAX_PRODUCT_QUALIFICATION_EVIDENCE_BYTES,
            "qualification evidence",
        )?;
        let evidence: Self =
            serde_json::from_value(value.clone()).context("decode qualification evidence")?;
        evidence.validate()?;
        Ok(evidence)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != PRODUCT_QUALIFICATION_EVIDENCE_SCHEMA {
            bail!("unsupported product qualification evidence schema");
        }
        validate_hash("qualified product witness", &self.product_witness_hash)?;
        self.witness_source.validate()?;
        self.product_coordinate.validate()?;
        self.policy_source.validate()?;
        match (
            &self.policy_source.policy.consumer_execution_context,
            &self.consumer_content,
        ) {
            (Some(context), Some(content)) => {
                content.validate_for(context, &content.definitions)?;
                content.declaration_authority.captured_relationship()?;
                if content.runtime_realization.manifest_hash != self.verifier.subject_manifest_hash
                    || content.runtime_realization.manifest_hash
                        != self.result.subject_manifest_hash
                {
                    bail!("qualified runtime realization differs from verifier subject");
                }
            }
            (None, None) => {}
            _ => bail!("qualification evidence consumer content differs from signed policy"),
        }
        match (
            &self.consumer_content,
            &self.qualification_worker_transcript_manifest_hash,
        ) {
            (Some(_), Some(hash)) => {
                validate_hash("qualification Worker transcript manifest", hash)?;
                if self.result.q_transcript_manifest_hash()? != hash {
                    bail!("qualification result changed its Q transcript manifest");
                }
            }
            (None, None) => {
                if self
                    .result
                    .probe_evidence
                    .get("qualification_worker_transcript_manifest_hash")
                    .is_some()
                {
                    bail!("qualification result Q reference has no admitted consumer content");
                }
            }
            (Some(_), None) => {
                bail!("qualification consumer evidence has no Q transcript manifest")
            }
            (None, Some(_)) => {
                bail!("qualification Worker transcript has no admitted consumer content")
            }
        }
        self.validate_origin_holdings()?;
        validate_qualification_execution(
            &self.policy_source,
            &self.verifier,
            &self.execution_proof,
            &self.result,
            &[],
        )?;
        for participant in &self.execution_proof.participants {
            if participant.verifier.chain_root_id == self.product_coordinate.chain_root_id
                || participant.verifier.thread_id == self.product_coordinate.thread_id
            {
                bail!("product producer cannot be its own qualification participant");
            }
        }
        self.validate_verifier_root_selections()?;
        if self.product_coordinate.chain_root_id == self.verifier.chain_root_id
            || self.product_coordinate.thread_id == self.verifier.thread_id
        {
            bail!("product qualification requires an independent verifier chain");
        }
        bounded(
            self,
            MAX_PRODUCT_QUALIFICATION_EVIDENCE_BYTES,
            "qualification evidence",
        )
    }

    fn validate_origin_holdings(&self) -> anyhow::Result<()> {
        self.origin_holdings.validate()?;
        let verifier = &self.origin_holdings.verifier;
        let (AdmittedLaunchArtifactIdentity::DirectItemExecutor { protocol_ref, .. }
        | AdmittedLaunchArtifactIdentity::ManagedRuntime { protocol_ref, .. }) =
            &self.verifier.artifact_identity;
        if *protocol_ref != verifier.execution_protocol {
            bail!(
                "qualification origin holding protocol differs from the verifier's admitted protocol"
            );
        }
        match self.verifier.process_settlement_authority {
            Some(settlement) => {
                if settlement != verifier.process_settlement_authority {
                    bail!(
                        "qualification origin holding settlement differs from the verifier's settlement"
                    );
                }
            }
            // A managed verifier has no direct process of its own: its holding
            // may claim no more than its direct participants proved.
            None => {
                for participant in &self.execution_proof.participants {
                    if let Some(settlement) = participant.verifier.process_settlement_authority
                        && !settlement.satisfies(verifier.process_settlement_authority)
                    {
                        bail!(
                            "qualification origin holding settlement is stronger than a participant's"
                        );
                    }
                }
            }
        }
        match (&self.consumer_content, &self.origin_holdings.worker) {
            (Some(_), Some(_)) | (None, None) => Ok(()),
            (Some(_), None) => {
                bail!("qualification consumer evidence has no Worker origin holding")
            }
            (None, Some(_)) => bail!("qualification Worker origin holding has no consumer content"),
        }
    }

    fn validate_verifier_root_selections(&self) -> anyhow::Result<()> {
        let Some(selections) = &self.verifier_root_selections else {
            return Ok(());
        };
        selections.validate()?;
        if selections.is_empty() {
            bail!("qualification verifier root selections must not be empty");
        }
        bounded(
            selections,
            MAX_PRODUCT_QUALIFICATION_SELECTIONS_BYTES,
            "qualification verifier root selections",
        )?;
        let subject = selections
            .get(&self.verifier.subject_declaration_id)
            .context("qualification verifier root selections omit the admitted subject")?;
        if subject.witness_hash != self.product_witness_hash
            || subject.witness_source != self.witness_source
            || subject.witness_coordinate != self.product_coordinate
            || subject.manifest_hash != self.verifier.subject_manifest_hash
            || subject.declaration_id != self.verifier.subject_declaration_id
            || subject.relationship.consumer.canonical_ref != self.verifier.canonical_ref
            || subject.relationship.consumer.declaration_id != self.verifier.subject_declaration_id
            || subject.relationship.qualification.policy_ref.is_some()
            || !subject
                .relationship
                .qualification
                .required_claims
                .is_empty()
            || subject.qualification.is_some()
        {
            bail!(
                "qualification verifier root selection contradicts its exact unqualified product subject"
            );
        }
        Ok(())
    }

    /// Exact published testimony retained by this qualification attestation.
    /// Historical verifier capsules and terminal coordinates remain non-owning.
    pub(crate) fn owning_attestation_hashes(&self) -> anyhow::Result<Vec<String>> {
        self.validate()?;
        let mut hashes = BTreeSet::from([self.product_witness_hash.clone()]);
        if let super::transfer::ProductWitnessSource::Received { acceptance_hash } =
            &self.witness_source
        {
            hashes.insert(acceptance_hash.clone());
        }
        if let Some(selections) = &self.verifier_root_selections {
            for (_, selection) in selections.iter() {
                hashes.insert(selection.witness_hash.clone());
                if let super::transfer::ProductWitnessSource::Received { acceptance_hash } =
                    &selection.witness_source
                {
                    hashes.insert(acceptance_hash.clone());
                }
                if let Some(qualification) = &selection.qualification {
                    hashes.insert(qualification.attestation_hash.clone());
                }
            }
        }
        Ok(hashes.into_iter().collect())
    }

    /// Semantic testimony keeps every fact except local receipt redemption.
    /// Full attestation bytes and the exact attestation hash remain retained.
    pub fn semantic_identity_value(&self) -> anyhow::Result<Value> {
        self.validate()?;
        let Self {
            schema,
            product_witness_hash,
            witness_source: _,
            product_coordinate,
            policy_source,
            consumer_content,
            qualification_worker_transcript_manifest_hash,
            verifier,
            origin_holdings,
            execution_proof,
            verifier_root_selections,
            result,
        } = self;
        #[derive(Serialize)]
        struct Identity<'a> {
            schema: &'a str,
            product_witness_hash: &'a str,
            product_coordinate: &'a ProductCaptureCoordinate,
            policy_source: &'a ProductQualificationPolicySource,
            consumer_content: &'a Option<ProductQualificationConsumerContentIdentity>,
            qualification_worker_transcript_manifest_hash: &'a Option<String>,
            verifier: &'a ProductQualificationVerifier,
            origin_holdings: &'a ProductQualificationOriginHoldings,
            execution_proof: &'a ProductQualificationExecutionProof,
            verifier_root_selections: Option<Value>,
            result: &'a ProductQualificationResult,
        }
        let verifier_root_selections = verifier_root_selections
            .as_ref()
            .map(ResolvedExternalProductSelections::semantic_identity_value)
            .transpose()?;
        Ok(serde_json::to_value(Identity {
            schema,
            product_witness_hash,
            product_coordinate,
            policy_source,
            consumer_content,
            qualification_worker_transcript_manifest_hash,
            verifier,
            origin_holdings,
            execution_proof,
            verifier_root_selections,
            result,
        })?)
    }

    pub(crate) fn execution_verifiers(
        &self,
    ) -> impl Iterator<Item = &ProductQualificationVerifier> {
        std::iter::once(&self.verifier).chain(
            self.execution_proof
                .participants
                .iter()
                .map(|participant| &participant.verifier),
        )
    }

    /// Current-source eligibility only. The app must additionally authenticate
    /// the product witness and issuer, check expiry, and prove that these exact
    /// current source identities were resolved under the caller's authority.
    pub fn validate_current_policy(
        &self,
        current_policy: &ProductQualificationPolicySource,
        current_verifier_effective_definition_digest: &str,
        required_claims: &[String],
    ) -> anyhow::Result<()> {
        self.validate()?;
        current_policy.validate()?;
        validate_hash(
            "current qualification verifier",
            current_verifier_effective_definition_digest,
        )?;
        if &self.policy_source != current_policy
            || self.verifier.effective_definition_digest
                != current_verifier_effective_definition_digest
        {
            return Err(QualificationRefused::stale(
                "qualification no longer matches the exact current policy and verifier",
            ));
        }
        self.result
            .validate_claims_for(&current_policy.policy, required_claims)
    }

    /// Fresh admission must re-establish executable/protocol/runtime identity
    /// as well as the effective item definition. Recovery uses the retained
    /// realization instead; it must not substitute today's installed code.
    pub fn validate_current_artifact(
        &self,
        current: &AdmittedLaunchArtifactIdentity,
    ) -> anyhow::Result<()> {
        self.validate()?;
        current.validate()?;
        if &self.verifier.artifact_identity != current {
            return Err(QualificationRefused::stale(
                "qualification no longer matches the exact current verifier runtime artifact",
            ));
        }
        Ok(())
    }

    pub fn sign_attestation(
        &self,
        signer: &dyn Signer,
        issued_at: String,
        expires_at: Option<String>,
    ) -> anyhow::Result<Attestation> {
        self.validate()?;
        Attestation::unsigned(
            self.result.subject_manifest_hash.clone(),
            PRODUCT_QUALIFICATION_CLAIM.into(),
            PRODUCT_QUALIFICATION_ATTESTATION_POLICY.into(),
            issued_at,
            expires_at,
            serde_json::to_value(self)?,
        )
        .sign(signer)
    }

    /// Structural decoding is not proof of successful execution or authority.
    pub fn from_attestation(attestation: &Attestation) -> anyhow::Result<Self> {
        attestation.validate()?;
        if attestation.claim != PRODUCT_QUALIFICATION_CLAIM
            || attestation.policy != PRODUCT_QUALIFICATION_ATTESTATION_POLICY
        {
            return Err(crate::caller_refusal::ATTESTATION_NOT_PRODUCT_QUALIFICATION.into_error());
        }
        let evidence = Self::from_value(&attestation.evidence)?;
        if attestation.subject_hash != evidence.result.subject_manifest_hash {
            bail!("qualification attestation subject disagrees with admitted verifier subject");
        }
        Ok(evidence)
    }

    /// Exact node/owner authentication. Expiry and current-source eligibility
    /// are intentionally separate admission duties, not ignored permissions.
    pub fn verify_attestation_for_owner(
        attestation: &Attestation,
        node_key: &lillux::crypto::PublicKey,
        owner_principal: &str,
    ) -> anyhow::Result<Self> {
        attestation.verify_with_key(node_key)?;
        let evidence = Self::from_attestation(attestation)?;
        if evidence.product_coordinate.owner_principal != owner_principal {
            bail!("qualification testimony belongs to another product owner");
        }
        Ok(evidence)
    }
}

/// Shared execution facts only. Source authentication and producer independence
/// remain with their respective testimony owners; this never grants publication.
pub(crate) fn validate_qualification_execution(
    policy: &ProductQualificationPolicySource,
    verifier: &ProductQualificationVerifier,
    proof: &ProductQualificationExecutionProof,
    result: &ProductQualificationResult,
    required_claims: &[String],
) -> anyhow::Result<()> {
    policy.validate()?;
    verifier.validate()?;
    proof.validate_for(verifier)?;
    require_retained_launch_shape(&policy.policy, proof)?;
    if policy.policy.consumer_execution_context.is_some() {
        if !matches!(
            proof.subordinate_attempt,
            Some(ProductQualificationSubordinateAttemptProof::RemoteConsumer { .. })
        ) {
            bail!("qualification consumer execution requires a remote consumer attempt");
        }
        result.q_transcript_manifest_hash()?;
    }
    if let Some(ProductQualificationSubordinateAttemptProof::RemoteConsumer { proof: remote }) =
        &proof.subordinate_attempt
    {
        let ryeos_external_execution_contract::restored_runtime_measurement::RemoteVerificationPurpose::ConsumerRuntime { coordinate, .. } = &remote.intent.purpose else {
            bail!("remote qualification proof has no consumer coordinate");
        };
        let scenario = policy
            .policy
            .producer_scenarios
            .get(&coordinate.scenario_id)
            .context("remote qualification proof has no signed producer scenario")?;
        if scenario.remote_verifier.is_none() {
            bail!("remote qualification proof scenario has no signed remote verifier");
        }
        if policy.policy.consumer_execution_context.is_some() {
            scenario
                .consumer_worker_request
                .as_ref()
                .context("consumer qualification scenario has no signed Worker request")?
                .validate()?;
        } else if scenario.remote_probe_input.is_none() {
            bail!("probe qualification scenario has no signed probe input");
        }
        let expected_references = serde_json::json!({
            "operation_id": remote.intent.operation_id,
            "evidence_sha256": remote.observation.evidence_sha256,
            "termination_operation_id": remote.termination_intent.operation_id,
            "terminal_observation_sha256": canonical_value_digest(&serde_json::to_value(&remote.terminal_observation)?)?,
        });
        if result.probe_evidence.get("remote_consumer_attempt") != Some(&expected_references)
            || result.probe_evidence.get("scoped_attempt").is_some()
        {
            bail!("qualification result remote references differ from daemon execution proof");
        }
        // Source/use/purpose and prerequisite history are corroborated by the
        // app proof owner, not inferred from scenario membership here.
    }
    if let Some(scoped) = proof
        .subordinate_attempt
        .as_ref()
        .and_then(ProductQualificationSubordinateAttemptProof::scoped_producer)
    {
        let scenario = policy
            .policy
            .producer_scenarios
            .get(&scoped.scenario_id)
            .context("qualification scoped attempt has no signed producer scenario")?;
        if scenario.recipe_ref.as_deref() != Some(scoped.producer_source.canonical_ref.as_str()) {
            bail!("qualification scoped attempt recipe differs from signed scenario");
        }
        let expected_coordinate = serde_json::json!({
            "attempt_id": scoped.attempt_id,
            "scenario_id": scoped.scenario_id,
            "observation_object_hash": scoped.observation_object_hash,
        });
        if result.probe_evidence.get("scoped_attempt") != Some(&expected_coordinate) {
            bail!("qualification result scoped attempt differs from daemon execution proof");
        }
    }
    for occurrence in std::iter::once(verifier).chain(
        proof
            .participants
            .iter()
            .map(|participant| &participant.verifier),
    ) {
        // A consumer policy names no minimum: its verifier's settlement is
        // held to the selected protocol's holding, which this crate cannot
        // read; the app checks it against the retained descriptor.
        if let (Some(actual), Some(minimum)) = (
            occurrence.process_settlement_authority,
            policy.policy.minimum_verifier_process_settlement,
        ) && !actual.satisfies(minimum)
        {
            bail!("qualification verifier settlement is weaker than signed policy");
        }
    }
    result.validate_claims_for(&policy.policy, required_claims)?;
    if verifier.canonical_ref != policy.policy.verifier_ref
        || verifier.subject_declaration_id != policy.policy.subject_declaration_id
        || verifier.admitted_parameters_digest != policy.policy.admitted_parameters_digest()?
        || verifier.subject_manifest_hash != result.subject_manifest_hash
        || verifier.result_digest != result.digest()?
    {
        bail!(
            "qualification testimony contradicts its policy, admitted subject or terminal result"
        );
    }
    Ok(())
}

fn require_retained_launch_shape(
    policy: &ProductQualificationPolicy,
    proof: &ProductQualificationExecutionProof,
) -> anyhow::Result<()> {
    if proof.launch_shape != policy.retained_launch_shape_for(proof.subordinate_attempt.as_ref())? {
        bail!(
            "qualification retained launch shape differs from the shape its signed policy declares"
        );
    }
    Ok(())
}

pub(crate) fn validate_claims(claims: &[String]) -> anyhow::Result<()> {
    if claims.is_empty() {
        bail!("qualification claims must not be empty");
    }
    validate_claims_allow_empty(claims)
}

fn validate_claims_allow_empty(claims: &[String]) -> anyhow::Result<()> {
    if claims.len() > MAX_PRODUCT_QUALIFICATION_CLAIMS
        || claims.windows(2).any(|pair| pair[0] >= pair[1])
    {
        bail!("qualification claims must be a bounded sorted unique set");
    }
    for claim in claims {
        validate_name(claim)?;
    }
    Ok(())
}

fn bounded_object(value: &Value, label: &str) -> anyhow::Result<()> {
    if !value.is_object() {
        bail!("{label} must be an object");
    }
    bounded(value, MAX_PROBE_VALUE_BYTES, label)
}

pub(crate) fn bounded(value: &impl Serialize, maximum: usize, label: &str) -> anyhow::Result<()> {
    let value = serde_json::to_value(value)?;
    if lillux::canonical_json(&value)?.len() > maximum {
        bail!("{label} exceeds its bounded wire contract");
    }
    Ok(())
}

pub(crate) fn exact_coordinate(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > 2048
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        bail!("{label} must be an exact bounded coordinate");
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod tests;

/// Exact qualification fixtures for cross-crate composed tests. Production
/// builds cannot name this surface; callers must explicitly enable the
/// repository's `test-support` feature.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::super::composition::ResolvedExternalProductSelections;

    pub fn qualified_runtime_selections(
        runtime_manifest_hash: &str,
    ) -> anyhow::Result<ResolvedExternalProductSelections> {
        let evidence = super::tests::dynamic_evidence_with_auxiliary_proof();
        let mut selections = evidence
            .verifier_root_selections
            .expect("qualified fixture retains verifier-root selections")
            .into_inner();
        let runtime = selections
            .get_mut("auxiliary")
            .expect("qualified fixture retains auxiliary runtime");
        runtime.manifest_hash = runtime_manifest_hash.to_owned();
        runtime.declaration.manifest_hash = runtime_manifest_hash.to_owned();
        let qualification = runtime
            .qualification
            .as_mut()
            .expect("qualified fixture retains runtime proof");
        qualification.evidence.result.subject_manifest_hash = runtime_manifest_hash.to_owned();
        qualification.evidence.verifier.subject_manifest_hash = runtime_manifest_hash.to_owned();
        qualification.evidence.verifier.result_digest = qualification.evidence.result.digest()?;
        ResolvedExternalProductSelections::new(selections)
    }

    pub fn launch_artifact_identity() -> crate::objects::AdmittedLaunchArtifactIdentity {
        super::tests::artifact_identity()
    }

    /// A structurally valid product qualification whose product belongs to
    /// `owner_principal`, for planting a node-signed record in a test node.
    pub fn product_qualification_evidence(
        owner_principal: &str,
    ) -> anyhow::Result<super::ProductQualificationEvidence> {
        let mut evidence = super::tests::evidence();
        evidence.product_coordinate.owner_principal = owner_principal.to_owned();
        evidence.validate()?;
        Ok(evidence)
    }
}
