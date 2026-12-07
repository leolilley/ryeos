//! Read-only consumer resolution, verification, fetch, and deployment planning.
//!
//! These operations deliberately produce immutable coordinates and plans. They
//! neither write the installed bundle registry nor authorize activation.

use ryeos_bundle_publication_contract::{
    BUNDLE_CATALOG_RELEASE_CLAIM, BUNDLE_GENERATION_RELEASE_CLAIM, BUNDLE_PUBLICATION_POLICY,
    BUNDLE_SET_RELEASE_CLAIM, SUBSTRATE_RELEASE_CLAIM,
};
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, bail};
use ryeos_bundle_publication_contract::{
    BundleCatalogPublication, BundleCatalogSnapshot, BundleGeneration, BundleSet, BundleTarget,
    MigrationDecision, MigrationRequirement, NodeBundleSelection, SubstrateRelease,
};
use ryeos_state::objects::Attestation;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

use super::{
    BundleReleaseEvidenceProof, PublicationObjectReader, PublisherMaterializationProof,
    ReleasePolicyBinding, VerifiedBundleGeneration, verify_bundle_generation,
};

pub const DEPLOYMENT_SELECTION_CLAIM: &str = "ryeos.node-bundle-selection.deploy.v1";
pub const BUNDLE_DEPLOYMENT_POLICY: &str = "ryeos.bundle-deployment.v1";
pub const CORE_BUNDLE_NAME: &str = "core";

/// Concrete proof authority for a remotely fetched closure. Reusing the
/// standalone publisher verifier is intentional: producer and consumer must
/// apply the same qualification, publisher-tool, closed-mutation, and policy
/// bindings to identical CAS bytes.
pub struct FetchedCasReleaseProof {
    inner: super::standalone_publisher::StandalonePublisherProof,
}

impl FetchedCasReleaseProof {
    pub fn from_current_policy(
        cas: Arc<lillux::CasStore>,
        policy: super::standalone_publisher::StandalonePublisherPolicy,
        binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<Self> {
        policy.validate()?;
        if policy.catalog_namespace != binding.catalog_namespace
            || policy.bundle_publication_policy_section_digest
                != binding.bundle_publication_policy_section_digest
            || policy.trust_epoch != binding.trust_epoch
        {
            bail!("fetched-CAS verifier policy differs from current consumer binding");
        }
        Ok(Self {
            inner: super::standalone_publisher::StandalonePublisherProof::new_resolving(
                cas, policy,
            )?,
        })
    }
}

impl PublisherMaterializationProof for FetchedCasReleaseProof {
    fn verify_closed_mutation(
        &self,
        result: &ryeos_bundle_publication_contract::PublisherMaterializationResult,
        input: &ryeos_state::objects::ExternalContentManifestObject,
        output: &ryeos_state::objects::ExternalContentManifestObject,
    ) -> anyhow::Result<()> {
        self.inner.verify_closed_mutation(result, input, output)
    }
}

impl BundleReleaseEvidenceProof for FetchedCasReleaseProof {
    fn verify_release_evidence(
        &self,
        generation: &BundleGeneration,
        accepted: &ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
        accepted_capture: &ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
        materialization: &ryeos_bundle_publication_contract::PublisherMaterializationResult,
        binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<()> {
        self.inner.verify_release_evidence(
            generation,
            accepted,
            accepted_capture,
            materialization,
            binding,
        )
    }

    fn verify_substrate_release_evidence(
        &self,
        release: &SubstrateRelease,
        accepted_result: &ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
        policy_binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<()> {
        self.inner
            .verify_substrate_release_evidence(release, accepted_result, policy_binding)
    }
}

/// Local policy and cryptographic authority. Structural decoding alone never
/// creates one of the verified consumer values below.
pub trait ConsumerPublicationPolicy: Send + Sync {
    fn verify_publisher_attestation(
        &self,
        attestation: &Attestation,
        expected_claim: &str,
    ) -> anyhow::Result<()>;

    fn verify_deployment_attestation(
        &self,
        attestation: &Attestation,
        selection: &NodeBundleSelection,
    ) -> anyhow::Result<()>;
}

/// What a node-issued deployment authorization must be backed by. The node
/// key alone is never authority: the selection names the operator-signed
/// request it was issued under, and this evidence confirms that request.
/// Implemented where the receipt store is (`ryeos-node`), so this crate stays
/// below it.
pub trait OperatorRequestEvidence: Send + Sync {
    /// Confirm that `request_digest` names a stored operator-signed request
    /// that: re-verifies from its original bytes with an operator signer; is
    /// the `node.bundle-set.update` operation; carries the selection's
    /// expected bundle set and catalog coordinate; and has not already
    /// authorized another selection. Any other outcome is a refusal.
    fn confirm(&self, request_digest: &str, selection: &NodeBundleSelection) -> anyhow::Result<()>;
}

/// The node's own key, accepted as a deployment issuer only together with
/// [`OperatorRequestEvidence`].
pub struct NodeDeploymentIssuer {
    pub fingerprint: String,
    pub key: lillux::crypto::VerifyingKey,
    pub evidence: Arc<dyn OperatorRequestEvidence>,
}

/// The one judgement of a deployment authorization, for every reader. A
/// future reader of a deployment authorization must call this and supply an
/// [`OperatorRequestEvidence`] whose receipts are node-signature-verified (a
/// delegate's own signature cannot be re-checked on read, so the verified
/// receipt is the evidence); no reader may judge an authorization another way.
/// The operator-signed form carries no `authorizing_request`; the node-signed
/// form carries exactly one and is accepted only through its evidence.
pub fn judge_deployment_attestation(
    operator_fingerprint: &str,
    operator_key: &lillux::crypto::VerifyingKey,
    node_issuer: Option<&NodeDeploymentIssuer>,
    attestation: &Attestation,
    selection: &NodeBundleSelection,
) -> anyhow::Result<()> {
    if attestation.claim != DEPLOYMENT_SELECTION_CLAIM
        || attestation.policy != BUNDLE_DEPLOYMENT_POLICY
        || attestation.expires_at.is_some()
    {
        bail!("deployment attestation violates explicit operator authorization");
    }
    let issuer = attestation.issuer_fingerprint()?;
    if issuer == operator_fingerprint {
        if selection.authorizing_request.is_some() {
            bail!("an operator-issued deployment selection names no authorizing request");
        }
        return attestation
            .verify_with_key(operator_key)
            .context("verify explicit deployment operator signature");
    }
    let Some(node) = node_issuer.filter(|node| node.fingerprint == issuer) else {
        bail!("deployment attestation violates explicit operator authorization");
    };
    let Some(request) = selection.authorizing_request.as_deref() else {
        bail!("a node-issued deployment selection must name its authorizing operator request");
    };
    attestation
        .verify_with_key(&node.key)
        .context("verify node deployment signature")?;
    node.evidence
        .confirm(request, selection)
        .context("confirm the operator request behind a node-issued deployment authorization")
}

/// Offline cryptographic authority compiled from one verified node-policy
/// generation and the node's pinned item-signer trust store. It retains exact
/// keys, rather than consulting mutable trust during an update transaction.
pub struct CurrentConsumerPublicationPolicy {
    namespace: String,
    publisher_fingerprint: String,
    publisher_key: lillux::crypto::VerifyingKey,
    /// The catalog publisher's trust alone: its record and, once retired,
    /// what it still verifies.
    publisher_trust: ryeos_engine::trust::TrustStore,
    generation_claim: String,
    set_claim: String,
    catalog_claim: String,
    publication_policy: String,
    operator_fingerprint: String,
    operator_key: lillux::crypto::VerifyingKey,
    node_issuer: Option<NodeDeploymentIssuer>,
    release_proof_policy: super::standalone_publisher::StandalonePublisherPolicy,
}

impl CurrentConsumerPublicationPolicy {
    pub fn from_verified_snapshot(
        snapshot: &ryeos_node_runtime::node_policy::NodePolicySnapshot,
        trust_store: &ryeos_engine::trust::TrustStore,
        namespace: &str,
        operator_fingerprint: &str,
        node_issuer: Option<NodeDeploymentIssuer>,
    ) -> anyhow::Result<Self> {
        let policy = snapshot
            .require::<ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy>(
        )?;
        policy.validate()?;
        let catalog = policy.require_catalog(namespace)?;
        if catalog.frozen {
            bail!("catalog namespace `{namespace}` is frozen for consumer admission");
        }
        let publisher = trust_store
            .get(&catalog.publisher_fingerprint)
            .with_context(|| format!("catalog publisher for `{namespace}` is not pinned"))?;
        if lillux::crypto::fingerprint(&publisher.verifying_key) != catalog.publisher_fingerprint {
            bail!("pinned catalog publisher key has an inconsistent fingerprint");
        }
        let operator = trust_store
            .get(operator_fingerprint)
            .context("deployment operator is not pinned")?;
        if lillux::crypto::fingerprint(&operator.verifying_key) != operator_fingerprint {
            bail!("pinned deployment operator key has an inconsistent fingerprint");
        }
        let release_proof_policy = super::standalone_publisher::StandalonePublisherPolicy {
            core_seed_qualification_policy: catalog.core_seed_qualification_policy.clone(),
            core_seed_qualification_verifier_effective_definition_digest: catalog
                .core_seed_qualification_verifier_effective_definition_digest
                .clone(),
            core_seed_qualification_verifier_artifact_identity: catalog
                .core_seed_qualification_verifier_artifact_identity
                .clone(),
            required_core_seed_qualification_claims: catalog
                .required_core_seed_qualification_claims
                .clone(),
            schema: "ryeos.standalone_bundle_publisher_policy.v2".to_owned(),
            catalog_namespace: namespace.to_owned(),
            catalog_publisher_fingerprint: catalog.publisher_fingerprint.clone(),
            bundle_publication_policy_section_digest: policy.section_digest()?,
            trust_epoch: catalog.trust_epoch,
            calibration_execution_environment: catalog.calibration_execution_environment.clone(),
            qualification_signer_public_key: catalog.qualification_signer_public_key,
            qualification_signer_fingerprint: catalog.qualification_signer_fingerprint.clone(),
            portable_qualification_policy: catalog.portable_qualification_policy.clone(),
            portable_qualification_verifier_effective_definition_digest: catalog
                .portable_qualification_verifier_effective_definition_digest
                .clone(),
            portable_qualification_verifier_artifact_identity: catalog
                .portable_qualification_verifier_artifact_identity
                .clone(),
            required_portable_qualification_claims: catalog
                .required_portable_qualification_claims
                .clone(),
            native_qualification_policy: catalog.native_qualification_policy.clone(),
            native_qualification_verifier_effective_definition_digest: catalog
                .native_qualification_verifier_effective_definition_digest
                .clone(),
            native_qualification_verifier_artifact_identity: catalog
                .native_qualification_verifier_artifact_identity
                .clone(),
            required_native_qualification_claims: catalog
                .required_native_qualification_claims
                .clone(),
            substrate_qualification_policy: catalog.substrate_qualification_policy.clone(),
            substrate_qualification_verifier_effective_definition_digest: catalog
                .substrate_qualification_verifier_effective_definition_digest
                .clone(),
            substrate_qualification_verifier_artifact_identity: catalog
                .substrate_qualification_verifier_artifact_identity
                .clone(),
            required_substrate_qualification_claims: catalog
                .required_substrate_qualification_claims
                .clone(),
            substrate_build_signer_public_key: catalog.substrate_build_signer_public_key,
            substrate_build_signer_fingerprint: catalog.substrate_build_signer_fingerprint.clone(),
            publisher_tool_effective_definition_digest: catalog
                .publisher_tool_effective_definition_digest
                .clone(),
            publisher_tool_artifact_identity_hash: catalog
                .publisher_tool_artifact_identity_hash
                .clone(),
        };
        release_proof_policy.validate()?;
        Ok(Self {
            namespace: namespace.to_owned(),
            publisher_fingerprint: catalog.publisher_fingerprint.clone(),
            publisher_key: publisher.verifying_key,
            publisher_trust: trust_store.restricted_to(&catalog.publisher_fingerprint),
            generation_claim: catalog.generation_claim.clone(),
            set_claim: catalog.set_claim.clone(),
            catalog_claim: catalog.catalog_publication_claim.clone(),
            publication_policy: catalog.policy.clone(),
            operator_fingerprint: operator_fingerprint.to_owned(),
            operator_key: operator.verifying_key,
            node_issuer,
            release_proof_policy,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn release_proof_policy(&self) -> &super::standalone_publisher::StandalonePublisherPolicy {
        &self.release_proof_policy
    }

    pub fn fetched_cas_release_proof(
        &self,
        cas: Arc<lillux::CasStore>,
    ) -> anyhow::Result<FetchedCasReleaseProof> {
        FetchedCasReleaseProof::from_current_policy(
            cas,
            self.release_proof_policy.clone(),
            &ReleasePolicyBinding {
                catalog_namespace: self.release_proof_policy.catalog_namespace.clone(),
                bundle_publication_policy_section_digest: self
                    .release_proof_policy
                    .bundle_publication_policy_section_digest
                    .clone(),
                trust_epoch: self.release_proof_policy.trust_epoch,
            },
        )
    }

    fn require_current_claim(&self, claim: &str) -> anyhow::Result<()> {
        if claim != self.generation_claim
            && claim != self.set_claim
            && claim != self.catalog_claim
            && claim != SUBSTRATE_RELEASE_CLAIM
        {
            bail!("publisher attestation claim is not authorized for this catalog");
        }
        Ok(())
    }
}

impl ConsumerPublicationPolicy for CurrentConsumerPublicationPolicy {
    fn verify_publisher_attestation(
        &self,
        attestation: &Attestation,
        expected_claim: &str,
    ) -> anyhow::Result<()> {
        self.require_current_claim(expected_claim)?;
        if attestation.claim != expected_claim
            || attestation.policy != self.publication_policy
            || attestation.expires_at.is_some()
            || attestation.issuer_fingerprint()? != self.publisher_fingerprint
        {
            bail!("publisher attestation violates current catalog authorization");
        }
        attestation
            .verify_with_key(&self.publisher_key)
            .context("verify current catalog publisher attestation")?;
        refuse_retired_unheld_attestation(&self.publisher_trust, attestation)
    }

    fn verify_deployment_attestation(
        &self,
        attestation: &Attestation,
        selection: &NodeBundleSelection,
    ) -> anyhow::Result<()> {
        judge_deployment_attestation(
            &self.operator_fingerprint,
            &self.operator_key,
            self.node_issuer.as_ref(),
            attestation,
            selection,
        )
    }
}

/// The CAS identity of a publication attestation: the SHA-256 of its
/// canonical JSON.
pub fn publication_attestation_hash(attestation: &Attestation) -> anyhow::Result<String> {
    Ok(lillux::cas::sha256_hex(
        lillux::canonical_json(&attestation.to_value())?.as_bytes(),
    ))
}

/// Refuse a publication attestation (catalog publication, curated set,
/// generation or substrate release) whose issuer `trust` records as retired,
/// unless the node held that exact attestation when it retired the issuer.
/// A catalog, set or generation a retired publisher signs later is refused
/// with `trust_signer_retired_unheld`; the ones behind the node's active
/// selection keep verifying.
pub fn refuse_retired_unheld_attestation(
    trust: &ryeos_engine::trust::TrustStore,
    attestation: &Attestation,
) -> anyhow::Result<()> {
    let issuer = attestation.issuer_fingerprint()?;
    let hash = publication_attestation_hash(attestation)?;
    trust.refuse_retired_unheld(
        issuer,
        &hash,
        &format!("publication attestation `{}` {hash}", attestation.claim),
    )?;
    Ok(())
}

#[derive(Debug)]
pub struct VerifiedConsumerSet {
    set_hash: String,
    set_attestation_hash: String,
    set: BundleSet,
    substrate_release: SubstrateRelease,
    generations: BTreeMap<String, VerifiedBundleGeneration>,
}

impl VerifiedConsumerSet {
    pub fn set_hash(&self) -> &str {
        &self.set_hash
    }
    pub fn set_attestation_hash(&self) -> &str {
        &self.set_attestation_hash
    }
    pub fn set(&self) -> &BundleSet {
        &self.set
    }
    pub fn substrate_release(&self) -> &SubstrateRelease {
        &self.substrate_release
    }
    pub fn generations(&self) -> &BTreeMap<String, VerifiedBundleGeneration> {
        &self.generations
    }
}

/// Exact immutable result of resolving one set channel. Fetch and deployment
/// consume this coordinate, never the floating channel tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSetCoordinate {
    pub catalog_publication_attestation_hash: String,
    pub catalog_publication_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_attestation_hash: String,
    pub set_hash: String,
}

/// One signed catalog publication's place in its namespace's sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogPosition {
    pub sequence: u64,
    pub publication_attestation_hash: String,
}

impl CatalogPosition {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.publication_attestation_hash.len() != 64
            || !self
                .publication_attestation_hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            bail!("catalog position publication attestation must be a lowercase 64-hex digest");
        }
        Ok(())
    }
}

/// An exact catalog coordinate below the node's high-water that the operator
/// explicitly allowed. It is recorded with the update, never inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRollback {
    pub catalog_namespace: String,
    pub high_water: CatalogPosition,
    pub selected: CatalogPosition,
}

impl CatalogRollback {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_catalog_namespace(&self.catalog_namespace)?;
        self.high_water.validate()?;
        self.selected.validate()?;
        if self.selected.sequence >= self.high_water.sequence {
            bail!("catalog rollback must select a sequence below the high-water");
        }
        Ok(())
    }

    /// The refusal this move would have met without explicit permission.
    pub fn refusal(&self) -> CatalogRollbackRefusal {
        CatalogRollbackRefusal::Rollback {
            catalog_namespace: self.catalog_namespace.clone(),
            high_water_sequence: self.high_water.sequence,
            high_water_publication_attestation_hash: self
                .high_water
                .publication_attestation_hash
                .clone(),
            served_sequence: self.selected.sequence,
            served_publication_attestation_hash: self.selected.publication_attestation_hash.clone(),
        }
    }
}

pub fn validate_catalog_namespace(value: &str) -> anyhow::Result<()> {
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_whitespace) {
        bail!("catalog namespace is empty, oversized, or contains whitespace");
    }
    Ok(())
}

/// Why a signed catalog publication was refused against the node's
/// high-water for its namespace.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogRollbackRefusal {
    #[error(
        "catalog_rollback_refused: catalog `{catalog_namespace}` served publication sequence \
         {served_sequence} ({served_publication_attestation_hash}), below this node's \
         high-water sequence {high_water_sequence} ({high_water_publication_attestation_hash}); \
         update from a catalog source that serves sequence {high_water_sequence} or later, or \
         deploy the older coordinate deliberately by naming it exactly with \
         --allow-catalog-rollback"
    )]
    Rollback {
        catalog_namespace: String,
        high_water_sequence: u64,
        high_water_publication_attestation_hash: String,
        served_sequence: u64,
        served_publication_attestation_hash: String,
    },
    #[error(
        "catalog_equivocation_refused: catalog `{catalog_namespace}` served publication \
         {served_publication_attestation_hash} at sequence {sequence}, but this node already \
         activated publication {high_water_publication_attestation_hash} at that sequence; the \
         publisher signed two publications for one sequence, so freeze the namespace in \
         bundle-publication policy and review the publisher's trust before updating from it"
    )]
    Equivocation {
        catalog_namespace: String,
        sequence: u64,
        high_water_publication_attestation_hash: String,
        served_publication_attestation_hash: String,
    },
}

impl CatalogRollbackRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rollback { .. } => "catalog_rollback_refused",
            Self::Equivocation { .. } => "catalog_equivocation_refused",
        }
    }
}

/// What activating one catalog publication does to its namespace's
/// high-water. The high-water never moves down: an allowed rollback keeps it
/// and records the move instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogAdmission {
    pub high_water: CatalogPosition,
    pub rollback: Option<CatalogRollback>,
}

/// Compare a served publication with the namespace's high-water. A lower
/// sequence is admitted only with `allow_rollback`; the same sequence with a
/// different publication is equivocation and is never admitted.
pub fn admit_catalog_position(
    catalog_namespace: &str,
    high_water: Option<&CatalogPosition>,
    served: CatalogPosition,
    allow_rollback: bool,
) -> Result<CatalogAdmission, CatalogRollbackRefusal> {
    let Some(high_water) = high_water else {
        return Ok(CatalogAdmission {
            high_water: served,
            rollback: None,
        });
    };
    if served.sequence == high_water.sequence
        && served.publication_attestation_hash != high_water.publication_attestation_hash
    {
        return Err(CatalogRollbackRefusal::Equivocation {
            catalog_namespace: catalog_namespace.to_owned(),
            sequence: served.sequence,
            high_water_publication_attestation_hash: high_water
                .publication_attestation_hash
                .clone(),
            served_publication_attestation_hash: served.publication_attestation_hash,
        });
    }
    if served.sequence >= high_water.sequence {
        return Ok(CatalogAdmission {
            high_water: served,
            rollback: None,
        });
    }
    let rollback = CatalogRollback {
        catalog_namespace: catalog_namespace.to_owned(),
        high_water: high_water.clone(),
        selected: served,
    };
    if !allow_rollback {
        return Err(rollback.refusal());
    }
    Ok(CatalogAdmission {
        high_water: high_water.clone(),
        rollback: Some(rollback),
    })
}

/// A verified set coordinate with its catalog publication's sequence and the
/// high-water it leaves once activated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogResolution {
    pub coordinate: ResolvedSetCoordinate,
    pub catalog_publication_sequence: u64,
    pub admission: CatalogAdmission,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFetchRequest {
    pub bundle_name: String,
    pub generation_hash: String,
    pub generation_attestation_hash: String,
    pub content_manifest_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerFetchPlan {
    pub set_attestation_hash: String,
    pub set_hash: String,
    pub requests: Vec<BundleFetchRequest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactSetAction {
    Add,
    Replace,
    Remove,
    Keep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactSetPlanEntry {
    pub bundle_name: String,
    pub action: ExactSetAction,
    pub installed_generation_hash: Option<String>,
    pub selected_generation_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactSetPlan {
    pub set_attestation_hash: String,
    pub set_hash: String,
    pub entries: Vec<ExactSetPlanEntry>,
    pub requires_stopped_node: bool,
}

#[derive(Debug)]
pub struct AdmittedNodeBundleSelection {
    selection_hash: String,
    authorization_hash: String,
    selection: NodeBundleSelection,
}

impl AdmittedNodeBundleSelection {
    pub fn selection_hash(&self) -> &str {
        &self.selection_hash
    }
    pub fn authorization_hash(&self) -> &str {
        &self.authorization_hash
    }
    pub fn selection(&self) -> &NodeBundleSelection {
        &self.selection
    }
}

pub struct SelectionAdmissionContext<'a> {
    pub target_identity: &'a str,
    pub substrate_image_digest: &'a str,
    pub substrate_protocol: u32,
    pub bundle_target: &'a BundleTarget,
    pub publication_policy_section_digest: &'a str,
    pub node_policy_generation_digest: &'a str,
    pub active_selection: Option<&'a str>,
}

/// Resolve one set channel from an authenticated catalog head. `high_water` is
/// the node's high-water for this namespace; a head below it, or a different
/// publication at the same sequence, is refused. A channel never rolls back.
pub fn resolve_set_channel(
    publication_attestation_hash: &str,
    catalog_namespace: &str,
    set_name: &str,
    channel: &str,
    high_water: Option<&CatalogPosition>,
    objects: &impl PublicationObjectReader,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
) -> anyhow::Result<CatalogResolution> {
    let publication_attestation = read_attestation(objects, publication_attestation_hash)?;
    verify_publisher_attestation(
        policy,
        &publication_attestation,
        BUNDLE_CATALOG_RELEASE_CLAIM,
    )?;
    let publication_hash = publication_attestation.subject_hash.clone();
    let publication =
        BundleCatalogPublication::from_current_value(&read_exact(objects, &publication_hash)?)?;
    if publication.catalog_namespace != catalog_namespace {
        bail!("catalog publication belongs to a different namespace");
    }
    let admission = admit_catalog_position(
        catalog_namespace,
        high_water,
        CatalogPosition {
            sequence: publication.sequence,
            publication_attestation_hash: publication_attestation_hash.to_owned(),
        },
        false,
    )?;
    let snapshot = BundleCatalogSnapshot::from_current_value(&read_exact(
        objects,
        &publication.snapshot_hash,
    )?)?;
    if publication_attestation.issuer != snapshot.publisher {
        bail!("catalog publication issuer and snapshot publisher disagree");
    }
    let selected = snapshot
        .set_channels
        .iter()
        .find(|entry| entry.set_name == set_name && entry.channel == channel)
        .context("catalog snapshot has no exact requested set channel")?;
    let set_attestation = read_attestation(objects, &selected.set_attestation_hash)?;
    verify_publisher_attestation(policy, &set_attestation, BUNDLE_SET_RELEASE_CLAIM)?;
    if set_attestation.issuer != snapshot.publisher {
        bail!("curated set issuer and catalog publisher disagree");
    }
    Ok(CatalogResolution {
        coordinate: ResolvedSetCoordinate {
            catalog_publication_attestation_hash: publication_attestation_hash.into(),
            catalog_publication_hash: publication_hash,
            catalog_snapshot_hash: publication.snapshot_hash,
            set_attestation_hash: selected.set_attestation_hash.clone(),
            set_hash: set_attestation.subject_hash,
        },
        catalog_publication_sequence: publication.sequence,
        admission,
    })
}

/// Verify a caller-supplied immutable coordinate without reintroducing a
/// mutable set/channel lookup. Every edge must be present in the exact signed
/// catalog publication and snapshot. A publication below `high_water` is
/// admitted only with `allow_rollback`, and the admission records it.
pub fn verify_exact_coordinate(
    coordinate: &ResolvedSetCoordinate,
    catalog_namespace: &str,
    high_water: Option<&CatalogPosition>,
    allow_rollback: bool,
    objects: &impl PublicationObjectReader,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
) -> anyhow::Result<CatalogResolution> {
    let publication_attestation =
        read_attestation(objects, &coordinate.catalog_publication_attestation_hash)?;
    verify_publisher_attestation(
        policy,
        &publication_attestation,
        BUNDLE_CATALOG_RELEASE_CLAIM,
    )?;
    if publication_attestation.subject_hash != coordinate.catalog_publication_hash {
        bail!("exact catalog publication attestation subjects another object");
    }
    let publication = BundleCatalogPublication::from_current_value(&read_exact(
        objects,
        &coordinate.catalog_publication_hash,
    )?)?;
    if publication.catalog_namespace != catalog_namespace
        || publication.snapshot_hash != coordinate.catalog_snapshot_hash
    {
        bail!("exact catalog coordinate disagrees with publication");
    }
    let admission = admit_catalog_position(
        catalog_namespace,
        high_water,
        CatalogPosition {
            sequence: publication.sequence,
            publication_attestation_hash: coordinate.catalog_publication_attestation_hash.clone(),
        },
        allow_rollback,
    )?;
    let snapshot = BundleCatalogSnapshot::from_current_value(&read_exact(
        objects,
        &coordinate.catalog_snapshot_hash,
    )?)?;
    if snapshot.publisher != publication_attestation.issuer
        || !snapshot
            .set_channels
            .iter()
            .any(|entry| entry.set_attestation_hash == coordinate.set_attestation_hash)
    {
        bail!("exact curated set is not retained by the signed catalog snapshot");
    }
    let set_attestation = read_attestation(objects, &coordinate.set_attestation_hash)?;
    verify_publisher_attestation(policy, &set_attestation, BUNDLE_SET_RELEASE_CLAIM)?;
    if set_attestation.issuer != snapshot.publisher
        || set_attestation.subject_hash != coordinate.set_hash
    {
        bail!("exact curated-set coordinate disagrees with publisher attestation");
    }
    Ok(CatalogResolution {
        coordinate: coordinate.clone(),
        catalog_publication_sequence: publication.sequence,
        admission,
    })
}

pub fn verify_curated_set(
    set_attestation_hash: &str,
    objects: &impl PublicationObjectReader,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
    materialization_proof: &(impl PublisherMaterializationProof + ?Sized),
    release_evidence_proof: &(impl BundleReleaseEvidenceProof + ?Sized),
    policy_binding: &ReleasePolicyBinding,
) -> anyhow::Result<VerifiedConsumerSet> {
    let set_attestation = read_attestation(objects, set_attestation_hash)?;
    verify_publisher_attestation(policy, &set_attestation, BUNDLE_SET_RELEASE_CLAIM)?;
    let set_hash = set_attestation.subject_hash.clone();
    let set = BundleSet::from_current_value(&read_exact(objects, &set_hash)?)?;
    verify_prospective_set(
        set_hash,
        set_attestation_hash.to_owned(),
        set,
        Some(&set_attestation.issuer),
        objects,
        policy,
        materialization_proof,
        release_evidence_proof,
        policy_binding,
    )
}

/// Admit a complete prospective set before it is retained or signed. Every
/// generation authorization and all generation evidence are verified exactly;
/// callers cannot turn structural set decoding into publication authority.
pub fn verify_prospective_set(
    set_hash: String,
    set_attestation_hash: String,
    set: BundleSet,
    expected_publisher: Option<&str>,
    objects: &impl PublicationObjectReader,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
    materialization_proof: &(impl PublisherMaterializationProof + ?Sized),
    release_evidence_proof: &(impl BundleReleaseEvidenceProof + ?Sized),
    policy_binding: &ReleasePolicyBinding,
) -> anyhow::Result<VerifiedConsumerSet> {
    set.validate()?;
    if set.migration_requirement != MigrationRequirement::None {
        bail!("consumer v1 refuses a set requiring migration");
    }
    let mut generations = BTreeMap::new();
    for entry in &set.entries {
        let attestation = read_attestation(objects, &entry.publisher_attestation_hash)?;
        verify_publisher_attestation(policy, &attestation, BUNDLE_GENERATION_RELEASE_CLAIM)?;
        if expected_publisher.is_some_and(|publisher| attestation.issuer != publisher) {
            bail!("generation and prospective set publishers disagree");
        }
        if attestation.subject_hash != entry.generation_hash {
            bail!("generation attestation subjects a different generation");
        }
        let generation =
            BundleGeneration::from_current_value(&read_exact(objects, &entry.generation_hash)?)?;
        if generation.bundle_name != entry.bundle_name
            || !generation_target_fits_set(&generation.target, &set.target)
            || generation.substrate_protocol != set.substrate_protocol
        {
            bail!("bundle set entry and generation identity disagree");
        }
        let verified = verify_bundle_generation(
            generation,
            objects,
            materialization_proof,
            release_evidence_proof,
            policy_binding,
        )?;
        generations.insert(entry.bundle_name.clone(), verified);
    }
    if !generations.contains_key(CORE_BUNDLE_NAME) {
        bail!("complete bundle set omits core");
    }
    let substrate_release_attestation =
        read_attestation(objects, &set.substrate_release_attestation_hash)?;
    verify_publisher_attestation(
        policy,
        &substrate_release_attestation,
        SUBSTRATE_RELEASE_CLAIM,
    )?;
    if expected_publisher.is_some_and(|publisher| substrate_release_attestation.issuer != publisher)
    {
        bail!("substrate release and prospective set publishers disagree");
    }
    let substrate_release = SubstrateRelease::from_current_value(&read_exact(
        objects,
        &substrate_release_attestation.subject_hash,
    )?)?;
    if substrate_release.catalog_namespace != policy_binding.catalog_namespace
        || substrate_release.bundle_publication_policy_section_digest
            != policy_binding.bundle_publication_policy_section_digest
        || substrate_release.trust_epoch != policy_binding.trust_epoch
    {
        bail!("substrate release differs from current publication policy binding");
    }
    let substrate_build =
        ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult::from_value(
            &read_exact(objects, &substrate_release.substrate_build_accepted_result_hash)?,
        )?;
    let selected_substrate = substrate_build
        .products
        .iter()
        .find(|product| {
            product.product_name == substrate_release.selected_substrate_product_identity
        })
        .context("substrate release selected product is absent from accepted result")?;
    if selected_substrate.witness_hash != substrate_release.selected_substrate_product_witness
        || substrate_release.qualification_evidence_hashes.len() != 1
    {
        bail!("substrate release build and qualification evidence disagree");
    }
    release_evidence_proof
        .verify_substrate_release_evidence(&substrate_release, &substrate_build, policy_binding)
        .context("substrate release evidence is unproven")?;
    verify_substrate_release_binding(&set, &substrate_release)?;
    Ok(VerifiedConsumerSet {
        set_hash,
        set_attestation_hash,
        set,
        substrate_release,
        generations,
    })
}

fn verify_substrate_release_binding(
    set: &BundleSet,
    substrate_release: &SubstrateRelease,
) -> anyhow::Result<()> {
    let core = set
        .entries
        .iter()
        .find(|entry| entry.bundle_name == CORE_BUNDLE_NAME)
        .context("complete bundle set omits core")?;
    if substrate_release.core_generation_hash != core.generation_hash
        || substrate_release.core_generation_attestation_hash != core.publisher_attestation_hash
        || substrate_release.substrate_protocol != set.substrate_protocol
        || substrate_release.target != set.target
    {
        bail!("substrate release does not authorize this set's exact Core and substrate");
    }
    Ok(())
}

pub fn plan_fetch(set: &VerifiedConsumerSet) -> ConsumerFetchPlan {
    let requests = set
        .set
        .entries
        .iter()
        .map(|entry| {
            let generation = set.generations[&entry.bundle_name].generation();
            BundleFetchRequest {
                bundle_name: entry.bundle_name.clone(),
                generation_hash: entry.generation_hash.clone(),
                generation_attestation_hash: entry.publisher_attestation_hash.clone(),
                // Core is seeded by and verified against the substrate. Its payload
                // is never fetched by normal bundle publication.
                content_manifest_hash: (entry.bundle_name != CORE_BUNDLE_NAME)
                    .then(|| generation.content_manifest_hash.clone()),
            }
        })
        .collect();
    ConsumerFetchPlan {
        set_attestation_hash: set.set_attestation_hash.clone(),
        set_hash: set.set_hash.clone(),
        requests,
    }
}

pub fn plan_exact_set(
    set: &VerifiedConsumerSet,
    installed: &BTreeMap<String, String>,
) -> anyhow::Result<ExactSetPlan> {
    let selected: BTreeMap<_, _> = set
        .set
        .entries
        .iter()
        .map(|entry| (entry.bundle_name.clone(), entry.generation_hash.clone()))
        .collect();
    let names: BTreeSet<_> = installed.keys().chain(selected.keys()).cloned().collect();
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let before = installed.get(&name).cloned();
        let after = selected.get(&name).cloned();
        let action = match (&before, &after) {
            (None, Some(_)) => ExactSetAction::Add,
            (Some(_), None) => ExactSetAction::Remove,
            (Some(left), Some(right)) if left == right => ExactSetAction::Keep,
            (Some(_), Some(_)) => ExactSetAction::Replace,
            (None, None) => unreachable!(),
        };
        if name == CORE_BUNDLE_NAME && action != ExactSetAction::Keep {
            bail!("normal bundle reconciliation requires core to remain exact and keep-only");
        }
        entries.push(ExactSetPlanEntry {
            bundle_name: name,
            action,
            installed_generation_hash: before,
            selected_generation_hash: after,
        });
    }
    Ok(ExactSetPlan {
        set_attestation_hash: set.set_attestation_hash.clone(),
        set_hash: set.set_hash.clone(),
        entries,
        requires_stopped_node: true,
    })
}

pub fn admit_node_bundle_selection(
    authorization_hash: &str,
    verified_set: &VerifiedConsumerSet,
    context: SelectionAdmissionContext<'_>,
    objects: &impl PublicationObjectReader,
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
) -> anyhow::Result<AdmittedNodeBundleSelection> {
    let authorization = read_attestation(objects, authorization_hash)?;
    let selection_hash = authorization.subject_hash.clone();
    let selection =
        NodeBundleSelection::from_current_value(&read_exact(objects, &selection_hash)?)?;
    policy.verify_deployment_attestation(&authorization, &selection)?;
    if authorization.claim != DEPLOYMENT_SELECTION_CLAIM
        || authorization.policy != BUNDLE_DEPLOYMENT_POLICY
        || authorization.expires_at.is_some()
    {
        bail!("deployment authorization has the wrong closed claim, policy, or expiry");
    }
    if selection.target_node_or_app_root_identity != context.target_identity
        || selection.substrate_image_digest != context.substrate_image_digest
        || selection.substrate_protocol != context.substrate_protocol
        || selection.bundle_set_hash != verified_set.set_hash
        || selection.curated_set_attestation_hash.as_deref()
            != Some(verified_set.set_attestation_hash.as_str())
        || selection.bundle_publication_policy_section_digest
            != context.publication_policy_section_digest
        || selection.node_policy_generation_digest != context.node_policy_generation_digest
        || selection.expected_active_selection.as_deref() != context.active_selection
        || selection.migration_decision != MigrationDecision::None
    {
        bail!("node bundle selection does not exactly match consumer admission context");
    }
    if verified_set.set.substrate_protocol != context.substrate_protocol {
        bail!("selected bundle set and substrate protocol disagree");
    }
    if &verified_set.set.target != context.bundle_target {
        bail!("selected bundle set and consumer target disagree");
    }
    if verified_set.substrate_release.substrate_image_digest != context.substrate_image_digest
        || verified_set.substrate_release.substrate_protocol != context.substrate_protocol
        || &verified_set.substrate_release.target != context.bundle_target
    {
        bail!("selected bundle set belongs to a different substrate release");
    }
    Ok(AdmittedNodeBundleSelection {
        selection_hash,
        authorization_hash: authorization_hash.into(),
        selection,
    })
}

// Portable generations contain no platform payload and can participate in a
// native set. Native generations must match the set exactly, including ABI;
// a portable set must never conceal a native generation.
fn generation_target_fits_set(generation: &BundleTarget, set: &BundleTarget) -> bool {
    matches!(generation, BundleTarget::Portable) || generation == set
}

fn read_attestation(
    objects: &impl PublicationObjectReader,
    hash: &str,
) -> anyhow::Result<Attestation> {
    Attestation::from_value(&read_exact(objects, hash)?)
        .with_context(|| format!("bundle publication attestation {hash} is invalid"))
}

fn verify_publisher_attestation(
    policy: &(impl ConsumerPublicationPolicy + ?Sized),
    attestation: &Attestation,
    expected_claim: &str,
) -> anyhow::Result<()> {
    if attestation.claim != expected_claim
        || attestation.policy != BUNDLE_PUBLICATION_POLICY
        || attestation.expires_at.is_some()
    {
        bail!("publisher attestation has the wrong closed claim, policy, or expiry");
    }
    policy.verify_publisher_attestation(attestation, expected_claim)
}

fn read_exact(
    objects: &impl PublicationObjectReader,
    expected_hash: &str,
) -> anyhow::Result<Value> {
    let value = objects
        .get_object(expected_hash)?
        .with_context(|| format!("bundle publication object {expected_hash} is absent"))?;
    let actual = lillux::cas::sha256_hex(lillux::canonical_json(&value)?.as_bytes());
    if actual != expected_hash {
        bail!("bundle publication object content disagrees with requested CAS identity");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_bundle_publication_contract::{BUNDLE_SET_KIND, BUNDLE_SET_SCHEMA, BundleSetEntry};

    /// A catalog-publication attestation issued by `issuer` over `subject`.
    fn catalog_attestation(issuer: &str, subject: char) -> Attestation {
        let mut attestation = Attestation::unsigned(
            hash(subject),
            BUNDLE_CATALOG_RELEASE_CLAIM.to_owned(),
            BUNDLE_PUBLICATION_POLICY.to_owned(),
            "2026-12-01T00:00:00Z".to_owned(),
            None,
            serde_json::json!({}),
        );
        attestation.issuer = format!("fp:{issuer}");
        attestation
    }

    /// The node trust of a catalog publisher in `status`, holding `held` when
    /// retired, restricted to that publisher as the consumer policy keeps it.
    fn publisher_trust(
        status: ryeos_engine::trust::SignerStatus,
        held: &[&Attestation],
    ) -> (ryeos_engine::trust::TrustStore, String) {
        let node = lillux::crypto::SigningKey::from_bytes(&[51; 32]).verifying_key();
        let publisher = lillux::crypto::SigningKey::from_bytes(&[52; 32]).verifying_key();
        let mut record = ryeos_engine::trust::SignerRecord::new(
            &publisher,
            "catalog-publisher",
            ryeos_engine::trust::SignerRole::Publisher,
            ryeos_engine::trust::SignerScope::publisher_default(),
            status,
        );
        record.event = "e".repeat(64);
        let fingerprint = record.fingerprint.clone();
        let digests = held
            .iter()
            .map(|attestation| publication_attestation_hash(attestation).unwrap())
            .collect();
        let trust = ryeos_engine::trust::TrustStore::from_registry(node, vec![record])
            .unwrap()
            .with_retired_holdings(ryeos_engine::trust::RetiredHoldings::new(
                &fingerprint,
                digests,
            ))
            .restricted_to(&fingerprint);
        (trust, fingerprint)
    }

    #[test]
    fn set_update_refuses_a_new_catalog_under_a_retired_publisher() {
        let (_, fingerprint) = publisher_trust(ryeos_engine::trust::SignerStatus::Retired, &[]);
        let held = catalog_attestation(&fingerprint, 'a');
        let (trust, _) = publisher_trust(ryeos_engine::trust::SignerStatus::Retired, &[&held]);
        let new_catalog = catalog_attestation(&fingerprint, 'b');

        let error = refuse_retired_unheld_attestation(&trust, &new_catalog)
            .expect_err("a retired publisher admits no catalog the node did not hold");
        let refusal = error
            .downcast_ref::<ryeos_engine::trust::TrustError>()
            .expect("typed trust refusal");
        assert_eq!(refusal.code(), "trust_signer_retired_unheld");
        assert!(error.to_string().contains(&fingerprint), "{error:#}");

        // The same catalog under an active publisher is not judged by holdings.
        let (active, _) = publisher_trust(ryeos_engine::trust::SignerStatus::Active, &[]);
        refuse_retired_unheld_attestation(&active, &new_catalog).unwrap();
    }

    #[test]
    fn held_catalog_under_a_retired_publisher_still_loads() {
        let (_, fingerprint) = publisher_trust(ryeos_engine::trust::SignerStatus::Retired, &[]);
        let held = catalog_attestation(&fingerprint, 'a');
        let (trust, _) = publisher_trust(ryeos_engine::trust::SignerStatus::Retired, &[&held]);
        assert!(trust.is_retired(&fingerprint));

        refuse_retired_unheld_attestation(&trust, &held)
            .expect("the catalog the node held at retirement keeps verifying");
    }

    fn hash(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    #[test]
    fn portable_members_compose_into_native_sets_without_erasing_native_target() {
        let portable = BundleTarget::Portable;
        let gnu = BundleTarget::Triple {
            triple: "x86_64-unknown-linux-gnu".into(),
        };
        let musl = BundleTarget::Triple {
            triple: "x86_64-unknown-linux-musl".into(),
        };
        let arm = BundleTarget::Triple {
            triple: "aarch64-unknown-linux-gnu".into(),
        };
        assert!(generation_target_fits_set(&portable, &portable));
        assert!(generation_target_fits_set(&portable, &gnu));
        assert!(generation_target_fits_set(&gnu, &gnu));
        assert!(!generation_target_fits_set(&gnu, &portable));
        assert!(!generation_target_fits_set(&gnu, &musl));
        assert!(!generation_target_fits_set(&gnu, &arm));
    }

    fn verified_set(entries: &[(&str, char)]) -> VerifiedConsumerSet {
        let entries = entries
            .iter()
            .map(|(name, byte)| BundleSetEntry {
                bundle_name: (*name).into(),
                generation_hash: hash(*byte),
                publisher_attestation_hash: hash(byte.to_ascii_uppercase()),
            })
            .collect();
        VerifiedConsumerSet {
            set_hash: hash('f'),
            set_attestation_hash: hash('e'),
            set: BundleSet {
                schema: BUNDLE_SET_SCHEMA.into(),
                kind: BUNDLE_SET_KIND.into(),
                set_name: "standard".into(),
                target: BundleTarget::Portable,
                substrate_protocol: 1,
                substrate_release_attestation_hash: hash('d'),
                entries,
                migration_requirement: MigrationRequirement::None,
            },
            substrate_release: SubstrateRelease {
                schema: ryeos_bundle_publication_contract::SUBSTRATE_RELEASE_SCHEMA.into(),
                kind: ryeos_bundle_publication_contract::SUBSTRATE_RELEASE_KIND.into(),
                catalog_namespace: "official".into(),
                bundle_publication_policy_section_digest: hash('8'),
                trust_epoch: 1,
                substrate_image_digest: format!("sha256:{}", hash('c')),
                substrate_protocol: 1,
                target: BundleTarget::Portable,
                substrate_build_accepted_result_hash: hash('9'),
                substrate_build_receipt_hash: hash('7'),
                selected_substrate_product_identity: "substrate".into(),
                selected_substrate_product_witness: hash('a'),
                qualification_evidence_hashes: vec![hash('b')],
                core_generation_hash: hash('3'),
                core_generation_attestation_hash: hash('3'.to_ascii_uppercase()),
            },
            generations: BTreeMap::new(),
        }
    }

    #[test]
    fn exact_plan_reports_all_four_actions_without_mutation() {
        let set = verified_set(&[("added", '1'), ("changed", '2'), ("core", '3')]);
        let installed = BTreeMap::from([
            ("changed".into(), hash('4')),
            ("core".into(), hash('3')),
            ("removed".into(), hash('5')),
        ]);
        let plan = plan_exact_set(&set, &installed).unwrap();
        let actions: BTreeMap<_, _> = plan
            .entries
            .iter()
            .map(|entry| (entry.bundle_name.as_str(), entry.action))
            .collect();
        assert_eq!(actions["added"], ExactSetAction::Add);
        assert_eq!(actions["changed"], ExactSetAction::Replace);
        assert_eq!(actions["core"], ExactSetAction::Keep);
        assert_eq!(actions["removed"], ExactSetAction::Remove);
        assert!(plan.requires_stopped_node);
    }

    #[test]
    fn exact_plan_refuses_core_replacement_or_removal() {
        let replacement = verified_set(&[("core", '2')]);
        let installed = BTreeMap::from([("core".into(), hash('1'))]);
        assert!(
            plan_exact_set(&replacement, &installed)
                .unwrap_err()
                .to_string()
                .contains("core")
        );

        let omission = verified_set(&[("knowledge", '2')]);
        assert!(
            plan_exact_set(&omission, &installed)
                .unwrap_err()
                .to_string()
                .contains("core")
        );
    }

    fn position(sequence: u64, byte: char) -> CatalogPosition {
        CatalogPosition {
            sequence,
            publication_attestation_hash: hash(byte),
        }
    }

    #[test]
    fn first_resolution_records_the_served_position() {
        let admission = admit_catalog_position("official", None, position(4, 'a'), false).unwrap();
        assert_eq!(admission.high_water, position(4, 'a'));
        assert_eq!(admission.rollback, None);
    }

    #[test]
    fn channel_resolution_refuses_older_sequence() {
        let refusal =
            admit_catalog_position("official", Some(&position(5, 'a')), position(4, 'b'), false)
                .unwrap_err();
        assert_eq!(refusal.code(), "catalog_rollback_refused");
        assert_eq!(
            refusal,
            CatalogRollbackRefusal::Rollback {
                catalog_namespace: "official".into(),
                high_water_sequence: 5,
                high_water_publication_attestation_hash: hash('a'),
                served_sequence: 4,
                served_publication_attestation_hash: hash('b'),
            }
        );
        let message = refusal.to_string();
        assert!(message.starts_with("catalog_rollback_refused:"));
        assert!(message.contains("--allow-catalog-rollback"));
    }

    #[test]
    fn channel_resolution_refuses_equal_sequence_other_hash() {
        for allow_rollback in [false, true] {
            let refusal = admit_catalog_position(
                "official",
                Some(&position(5, 'a')),
                position(5, 'b'),
                allow_rollback,
            )
            .unwrap_err();
            assert_eq!(refusal.code(), "catalog_equivocation_refused");
            assert!(
                refusal
                    .to_string()
                    .starts_with("catalog_equivocation_refused:")
            );
        }
    }

    #[test]
    fn channel_resolution_accepts_newer_and_equal_same_hash() {
        let newer =
            admit_catalog_position("official", Some(&position(5, 'a')), position(6, 'b'), false)
                .unwrap();
        assert_eq!(newer.high_water, position(6, 'b'));
        assert_eq!(newer.rollback, None);

        let same =
            admit_catalog_position("official", Some(&position(5, 'a')), position(5, 'a'), false)
                .unwrap();
        assert_eq!(same.high_water, position(5, 'a'));
        assert_eq!(same.rollback, None);
    }

    #[test]
    fn exact_coordinate_rollback_needs_explicit_allow() {
        assert!(
            admit_catalog_position("official", Some(&position(5, 'a')), position(3, 'b'), false)
                .is_err()
        );
        let allowed =
            admit_catalog_position("official", Some(&position(5, 'a')), position(3, 'b'), true)
                .unwrap();
        assert_eq!(allowed.high_water, position(5, 'a'));
        let rollback = allowed.rollback.unwrap();
        assert_eq!(
            rollback,
            CatalogRollback {
                catalog_namespace: "official".into(),
                high_water: position(5, 'a'),
                selected: position(3, 'b'),
            }
        );
        rollback.validate().unwrap();
        assert_eq!(rollback.refusal().code(), "catalog_rollback_refused");
    }

    #[test]
    fn substrate_release_must_bind_exact_core_protocol_and_target() {
        let set = verified_set(&[("core", '3'), ("knowledge", '4')]);
        assert!(verify_substrate_release_binding(&set.set, &set.substrate_release).is_ok());

        let mut wrong_core = set.substrate_release.clone();
        wrong_core.core_generation_hash = hash('9');
        assert!(verify_substrate_release_binding(&set.set, &wrong_core).is_err());

        let mut wrong_protocol = set.substrate_release.clone();
        wrong_protocol.substrate_protocol = 2;
        assert!(verify_substrate_release_binding(&set.set, &wrong_protocol).is_err());

        let mut wrong_target = set.substrate_release.clone();
        wrong_target.target = BundleTarget::Triple {
            triple: "x86_64-unknown-linux-gnu".into(),
        };
        assert!(verify_substrate_release_binding(&set.set, &wrong_target).is_err());
    }

    // ----- the deployment authorization judgement -----

    struct TestSigner {
        key: lillux::crypto::SigningKey,
        fingerprint: String,
    }

    impl TestSigner {
        fn new(seed: u8) -> Self {
            let key = lillux::crypto::SigningKey::from_bytes(&[seed; 32]);
            let fingerprint = lillux::crypto::fingerprint(&key.verifying_key());
            Self { key, fingerprint }
        }
    }

    impl ryeos_state::signer::Signer for TestSigner {
        fn sign(&self, data: &[u8]) -> Vec<u8> {
            use lillux::crypto::Signer as _;
            self.key.sign(data).to_bytes().to_vec()
        }
        fn fingerprint(&self) -> &str {
            &self.fingerprint
        }
        fn verifying_key(&self) -> lillux::crypto::VerifyingKey {
            self.key.verifying_key()
        }
    }

    fn deployment_selection(authorizing_request: Option<String>) -> NodeBundleSelection {
        NodeBundleSelection {
            schema: ryeos_bundle_publication_contract::NODE_BUNDLE_SELECTION_SCHEMA.to_owned(),
            kind: ryeos_bundle_publication_contract::NODE_BUNDLE_SELECTION_KIND.to_owned(),
            target_node_or_app_root_identity: "node:local/app:root".to_owned(),
            substrate_image_digest: format!("sha256:{}", hash('1')),
            substrate_protocol: 1,
            bundle_set_hash: hash('2'),
            curated_set_attestation_hash: Some(hash('3')),
            bundle_publication_policy_section_digest: hash('4'),
            node_policy_generation_digest: hash('5'),
            expected_active_selection: None,
            migration_decision: MigrationDecision::None,
            authorizing_request,
        }
    }

    fn deployment_attestation(signer: &TestSigner) -> Attestation {
        Attestation::unsigned(
            hash('9'),
            DEPLOYMENT_SELECTION_CLAIM.to_owned(),
            BUNDLE_DEPLOYMENT_POLICY.to_owned(),
            "2026-12-07T00:00:00Z".to_owned(),
            None,
            serde_json::json!({}),
        )
        .sign(signer)
        .unwrap()
    }

    /// Evidence that accepts exactly one request digest, once.
    struct OneRequest {
        digest: String,
        spent: std::sync::atomic::AtomicBool,
    }

    impl OperatorRequestEvidence for OneRequest {
        fn confirm(
            &self,
            request_digest: &str,
            _selection: &NodeBundleSelection,
        ) -> anyhow::Result<()> {
            if request_digest != self.digest {
                bail!("no stored operator request has that digest");
            }
            if self.spent.swap(true, std::sync::atomic::Ordering::SeqCst) {
                bail!("that operator request already authorized a selection");
            }
            Ok(())
        }
    }

    struct Fixture {
        operator: TestSigner,
        node: TestSigner,
        issuer: NodeDeploymentIssuer,
    }

    fn fixture(request: &str) -> Fixture {
        let operator = TestSigner::new(61);
        let node = TestSigner::new(62);
        let issuer = NodeDeploymentIssuer {
            fingerprint: node.fingerprint.clone(),
            key: node.key.verifying_key(),
            evidence: Arc::new(OneRequest {
                digest: request.to_owned(),
                spent: std::sync::atomic::AtomicBool::new(false),
            }),
        };
        Fixture {
            operator,
            node,
            issuer,
        }
    }

    fn judge(
        fx: &Fixture,
        attestation: &Attestation,
        selection: &NodeBundleSelection,
    ) -> anyhow::Result<()> {
        judge_deployment_attestation(
            &fx.operator.fingerprint,
            &fx.operator.key.verifying_key(),
            Some(&fx.issuer),
            attestation,
            selection,
        )
    }

    #[test]
    fn the_operator_signed_form_verifies_with_no_evidence() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.operator);
        judge(&fx, &attestation, &deployment_selection(None)).unwrap();
    }

    #[test]
    fn an_operator_signed_selection_that_names_a_request_is_refused() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.operator);
        let selection = deployment_selection(Some(hash('a')));
        assert!(judge(&fx, &attestation, &selection).is_err());
    }

    #[test]
    fn a_node_signed_selection_with_its_request_is_accepted() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.node);
        judge(&fx, &attestation, &deployment_selection(Some(hash('a')))).unwrap();
    }

    #[test]
    fn a_node_signed_selection_with_no_request_is_refused() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.node);
        let error = judge(&fx, &attestation, &deployment_selection(None)).unwrap_err();
        assert!(
            format!("{error:#}").contains("must name its authorizing"),
            "{error:#}"
        );
    }

    #[test]
    fn a_node_signed_selection_with_a_wrong_request_digest_is_refused() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.node);
        assert!(judge(&fx, &attestation, &deployment_selection(Some(hash('b')))).is_err());
    }

    #[test]
    fn a_request_authorizes_one_selection_only() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.node);
        let selection = deployment_selection(Some(hash('a')));
        judge(&fx, &attestation, &selection).unwrap();
        let error = judge(&fx, &attestation, &selection).unwrap_err();
        assert!(
            format!("{error:#}").contains("already authorized"),
            "{error:#}"
        );
    }

    #[test]
    fn a_signer_that_is_neither_operator_nor_node_is_refused() {
        let fx = fixture(&hash('a'));
        let stranger = TestSigner::new(63);
        let attestation = deployment_attestation(&stranger);
        assert!(judge(&fx, &attestation, &deployment_selection(Some(hash('a')))).is_err());
        assert!(judge(&fx, &attestation, &deployment_selection(None)).is_err());
    }

    #[test]
    fn a_policy_with_no_node_issuer_refuses_a_node_signed_selection() {
        let fx = fixture(&hash('a'));
        let attestation = deployment_attestation(&fx.node);
        let result = judge_deployment_attestation(
            &fx.operator.fingerprint,
            &fx.operator.key.verifying_key(),
            None,
            &attestation,
            &deployment_selection(Some(hash('a'))),
        );
        assert!(result.is_err());
    }
}
