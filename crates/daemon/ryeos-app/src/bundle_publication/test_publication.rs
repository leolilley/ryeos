//! A complete, minimal published bundle set signed in this process, for tests
//! that need a set the consumer's verification reads end to end.
//!
//! Everything the consumer reads is signed for real by a test publisher key:
//! the generation, set, substrate release and catalog publication
//! attestations, with the canonical bytes and hashes the verifiers recompute.
//! What is left out is the release evidence (the qualification and build
//! witnesses the release pipeline produces): [`AcceptingProof`] stands in for
//! it, and its name says so. Nothing here is reachable without `test-support`,
//! so no shipped policy can trust the publisher key or the accepting proof.

use std::path::Path;

pub use ryeos_bundle_publication_contract::BundleTarget;

use anyhow::Context as _;
use ryeos_bundle_publication_contract::{
    BUNDLE_CATALOG_PUBLICATION_KIND, BUNDLE_CATALOG_PUBLICATION_SCHEMA,
    BUNDLE_CATALOG_RELEASE_CLAIM, BUNDLE_CATALOG_SNAPSHOT_KIND, BUNDLE_CATALOG_SNAPSHOT_SCHEMA,
    BUNDLE_GENERATION_KIND, BUNDLE_GENERATION_RELEASE_CLAIM, BUNDLE_GENERATION_SCHEMA,
    BUNDLE_PUBLICATION_POLICY, BUNDLE_SET_KIND, BUNDLE_SET_RELEASE_CLAIM, BUNDLE_SET_SCHEMA,
    BundleBuildProfile, BundleCatalogPublication, BundleCatalogSnapshot, BundleGeneration,
    BundleSet, BundleSetEntry, MigrationRequirement, PUBLISHER_MATERIALIZATION_RESULT_KIND,
    PUBLISHER_MATERIALIZATION_RESULT_SCHEMA, PublisherMaterializationResult,
    PublisherMutationContract, SUBSTRATE_BUILD_RECEIPT_KIND, SUBSTRATE_BUILD_RECEIPT_SCHEMA,
    SUBSTRATE_RELEASE_CLAIM, SUBSTRATE_RELEASE_KIND, SUBSTRATE_RELEASE_SCHEMA, SetCatalogChannel,
    SubstrateBuildReceipt, SubstrateRelease,
};
use ryeos_state::{
    external_content::products::accepted_result::{
        PRODUCT_BUILD_ACCEPTED_RESULT_KIND, PRODUCT_BUILD_ACCEPTED_RESULT_SCHEMA,
        ProductBuildAcceptedResult,
    },
    objects::{
        Attestation, EXTERNAL_CONTENT_MANIFEST_KIND, EXTERNAL_CONTENT_TREE_SCHEMA,
        ExternalContentManifestObject,
    },
    signer::Signer,
};
use serde_json::{Value, json};

use super::consumer::{
    ConsumerPublicationPolicy, DeploymentJudge, NodeSignedSelections, ResolvedSetCoordinate,
};
use super::{
    BundleReleaseEvidenceProof, PublisherMaterializationProof, ReleasePolicyBinding, tree,
};

/// The test publisher: the only key a fixture policy trusts.
pub struct TestPublisher {
    key: lillux::crypto::Ed25519SigningKey,
    fingerprint: String,
}

impl TestPublisher {
    pub fn from_seed(seed: u8) -> Self {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
        let fingerprint = lillux::crypto::fingerprint(&key.public_key());
        Self { key, fingerprint }
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn public_key(&self) -> lillux::crypto::PublicKey {
        self.key.public_key()
    }

    fn attest(&self, subject: &str, claim: &str) -> anyhow::Result<Attestation> {
        Attestation::unsigned(
            subject.to_owned(),
            claim.to_owned(),
            BUNDLE_PUBLICATION_POLICY.to_owned(),
            "2026-12-01T00:00:00Z".to_owned(),
            None,
            json!({}),
        )
        .sign(self)
    }
}

impl Signer for TestPublisher {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.key.sign(data).as_bytes().to_vec()
    }

    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn verifying_key(&self) -> lillux::crypto::PublicKey {
        self.key.public_key()
    }
}

/// A consumer policy that trusts exactly the test publisher, for every claim.
pub struct TestPublisherPolicy {
    publisher_fingerprint: String,
    publisher_key: lillux::crypto::PublicKey,
    deployment: Option<Deployment>,
}

struct Deployment {
    judge: DeploymentJudge,
    node_signed: Option<NodeSignedSelections>,
}

impl TestPublisherPolicy {
    pub fn trusting(publisher: &TestPublisher) -> Self {
        Self {
            publisher_fingerprint: publisher.fingerprint().to_owned(),
            publisher_key: publisher.public_key(),
            deployment: None,
        }
    }

    /// Judge deployment selections as the node's policy does: the operator's
    /// signature stands, and a node-signed one stands behind its applied
    /// request.
    pub fn judging_deployments(
        self,
        operator_key: lillux::crypto::PublicKey,
        node_signed: Option<NodeSignedSelections>,
    ) -> Self {
        self.judging_deployments_as(DeploymentJudge::from_key(operator_key), node_signed)
    }

    /// As `judging_deployments`, with the judge the production policy builds
    /// from a judged key.
    pub fn judging_deployments_as(
        mut self,
        judge: DeploymentJudge,
        node_signed: Option<NodeSignedSelections>,
    ) -> Self {
        self.deployment = Some(Deployment { judge, node_signed });
        self
    }
}

impl ConsumerPublicationPolicy for TestPublisherPolicy {
    fn verify_publisher_attestation(
        &self,
        attestation: &Attestation,
        expected_claim: &str,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            attestation.claim == expected_claim
                && attestation.issuer_fingerprint()? == self.publisher_fingerprint,
            "attestation is not the test publisher's claim"
        );
        attestation.verify_with_key(&self.publisher_key)
    }

    fn verify_deployment_attestation(&self, attestation: &Attestation) -> anyhow::Result<()> {
        let deployment = self
            .deployment
            .as_ref()
            .context("the test publisher policy was not given a deployment judge")?;
        deployment
            .judge
            .verify(attestation, deployment.node_signed.as_ref())
    }
}

/// Stands in for the release pipeline's evidence: it accepts every
/// materialization and every release or substrate evidence. Use it only where
/// a test is about what follows the verification of a set.
pub struct AcceptingProof;

impl PublisherMaterializationProof for AcceptingProof {
    fn verify_closed_mutation(
        &self,
        _result: &PublisherMaterializationResult,
        _input: &ExternalContentManifestObject,
        _output: &ExternalContentManifestObject,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

impl BundleReleaseEvidenceProof for AcceptingProof {
    fn verify_release_evidence(
        &self,
        _generation: &BundleGeneration,
        _accepted: &ProductBuildAcceptedResult,
        _accepted_capture: &ProductBuildAcceptedResult,
        _materialization: &PublisherMaterializationResult,
        _binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn verify_substrate_release_evidence(
        &self,
        _release: &SubstrateRelease,
        _accepted_result: &ProductBuildAcceptedResult,
        _binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

/// What a published set is built from.
pub struct SetSpec<'a> {
    pub publisher: &'a TestPublisher,
    pub binding: ReleasePolicyBinding,
    pub set_name: &'a str,
    pub target: BundleTarget,
    pub substrate_protocol: u32,
    pub substrate_image_digest: &'a str,
    /// The catalog sequence of this publication and the attestation of the
    /// publication it follows.
    pub sequence: u64,
    pub previous_publication_attestation_hash: Option<String>,
    /// Each bundle's name and the real tree whose capture is its content.
    /// `core` is required.
    pub bundles: Vec<(&'a str, &'a Path)>,
}

/// The hashes a consumer is handed and the pieces a test wants to name.
pub struct PublishedSet {
    pub coordinate: ResolvedSetCoordinate,
    pub set: BundleSet,
    pub generation_hashes: Vec<(String, String)>,
}

fn put(cas: &lillux::CasStore, value: &Value) -> anyhow::Result<String> {
    Ok(cas.put_object(value)?.hash)
}

fn fill(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}

/// Sign a complete set into `cas`: one generation per bundle, the substrate
/// release over the `core` generation, the set, the catalog snapshot and the
/// catalog publication, each attested by the test publisher.
pub fn publish_set(cas: &lillux::CasStore, spec: &SetSpec<'_>) -> anyhow::Result<PublishedSet> {
    anyhow::ensure!(
        spec.bundles.iter().any(|(name, _)| *name == "core"),
        "a published set carries core"
    );
    let ownership =
        ryeos_bundle_publication_contract::BundlePayloadOwnership::from_current_value(&json!({
            "schema": "ryeos.bundle_payload_ownership.v2",
            "kind": "bundle_payload_ownership",
            "host_packages": [], "no_default_features_packages": [],
            "feature_implications": {},
            "data_only_bundles": spec.bundles.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            "host_only_bundles": [], "bundles": []
        }))?;
    let ownership_hash = put(cas, &ownership.to_value()?)?;
    // Every object a closure walk follows is stored, so a sweep over the set
    // finds it whole: the witness and qualification attestations, the item
    // source and the input tree's blob stand in for the release pipeline's.
    let witness = put(
        cas,
        &spec
            .publisher
            .attest(&ownership_hash, "ryeos.test.product-witness")?
            .to_value(),
    )?;
    let qualification = put(
        cas,
        &spec
            .publisher
            .attest(&ownership_hash, "ryeos.test.qualification")?
            .to_value(),
    )?;
    let item_blob = cas.put_blob(b"item")?.hash;
    let item_hash = put(
        cas,
        &json!({
            "kind": "item_source",
            "item_ref": ".ryeos/manifest.yaml",
            "content_blob_hash": item_blob,
            "integrity": "none",
            "signature_info": null,
            "mode": null
        }),
    )?;
    let input_blob = cas.put_blob(b"input")?.hash;
    let accepted_hash = put(
        cas,
        &json!({
            "schema": PRODUCT_BUILD_ACCEPTED_RESULT_SCHEMA,
            "kind": PRODUCT_BUILD_ACCEPTED_RESULT_KIND,
            "owner_principal": format!("fp:{}", spec.publisher.fingerprint()),
            "producer_ref": "directive:build/example",
            "producer_project_snapshot_hash": fill('c'),
            "producer_effective_definition_digest": fill('d'),
            "producer_parameters_digest": fill('e'),
            "producer_partition_identity": fill('f'),
            "products": [{"product_name": "bundle", "witness_hash": witness, "qualification_hash": null},
                         {"product_name": "substrate", "witness_hash": witness, "qualification_hash": null}]
        }),
    )?;
    let input_hash = put(
        cas,
        &json!({
            "schema": EXTERNAL_CONTENT_TREE_SCHEMA,
            "kind": EXTERNAL_CONTENT_MANIFEST_KIND,
            "entries": [{"path": "input", "kind": "file", "mode": 420, "blob_hash": input_blob, "size": 5}],
            "entry_count": 1,
            "total_bytes": 5
        }),
    )?;
    let mut entries = Vec::new();
    let mut generation_hashes = Vec::new();
    let mut core: Option<(String, String)> = None;
    for (name, tree_path) in &spec.bundles {
        let captured = tree::capture_bundle_tree(
            tree_path,
            cas,
            &ryeos_state::LaunchCaptureBudget::at_format_ceilings(),
        )
        .with_context(|| format!("capture the {name} tree"))?;
        let materialization = PublisherMaterializationResult {
            schema: PUBLISHER_MATERIALIZATION_RESULT_SCHEMA.into(),
            kind: PUBLISHER_MATERIALIZATION_RESULT_KIND.into(),
            accepted_product_result_hash: accepted_hash.clone(),
            selected_product_identity: "bundle".into(),
            selected_product_witness: witness.clone(),
            input_content_manifest_hash: input_hash.clone(),
            output_content_manifest_hash: captured.manifest_hash().to_owned(),
            output_manifest_item_hash: item_hash.clone(),
            publisher_fingerprint: spec.publisher.fingerprint().to_owned(),
            publisher_tool_effective_definition_digest: fill('5'),
            publisher_tool_artifact_identity_hash: fill('6'),
            mutation_contract: PublisherMutationContract::RyeosBundleSignV1,
        };
        let materialization_hash = put(cas, &materialization.to_value()?)?;
        let generation = BundleGeneration {
            schema: BUNDLE_GENERATION_SCHEMA.into(),
            kind: BUNDLE_GENERATION_KIND.into(),
            bundle_name: (*name).to_owned(),
            authored_version: "1.0.0".into(),
            content_manifest_hash: captured.manifest_hash().to_owned(),
            manifest_item_hash: item_hash.clone(),
            target: spec.target.clone(),
            build_profile: BundleBuildProfile::Release,
            substrate_protocol: spec.substrate_protocol,
            bundle_manifest_format: "ryeos.bundle-manifest/v1".into(),
            accepted_product_result_hash: accepted_hash.clone(),
            selected_product_identity: "bundle".into(),
            selected_product_witness: witness.clone(),
            publisher_materialization_result_hash: materialization_hash,
            accepted_capture_result_hash: accepted_hash.clone(),
            selected_signed_product_identity: "bundle".into(),
            selected_signed_product_witness: witness.clone(),
            payload_ownership_hash: ownership_hash.clone(),
            source_snapshot_hash: None,
            qualification_evidence_hashes: vec![],
            provenance_hash: None,
            sbom_hash: None,
        };
        let generation_hash = put(cas, &generation.to_value()?)?;
        let attestation_hash = put(
            cas,
            &spec
                .publisher
                .attest(&generation_hash, BUNDLE_GENERATION_RELEASE_CLAIM)?
                .to_value(),
        )?;
        if *name == "core" {
            core = Some((generation_hash.clone(), attestation_hash.clone()));
        }
        generation_hashes.push(((*name).to_owned(), generation_hash.clone()));
        entries.push(BundleSetEntry {
            bundle_name: (*name).to_owned(),
            generation_hash,
            publisher_attestation_hash: attestation_hash,
        });
    }
    entries.sort_by(|a, b| a.bundle_name.cmp(&b.bundle_name));
    let (core_generation_hash, core_generation_attestation_hash) =
        core.context("core generation")?;
    let receipt = SubstrateBuildReceipt {
        schema: SUBSTRATE_BUILD_RECEIPT_SCHEMA.into(),
        kind: SUBSTRATE_BUILD_RECEIPT_KIND.into(),
        substrate_image_digest: spec.substrate_image_digest.to_owned(),
        substrate_protocol: spec.substrate_protocol,
        target: spec.target.clone(),
        core_generation_hash: core_generation_hash.clone(),
    };
    let receipt_hash = put(cas, &receipt.to_value()?)?;
    let release = SubstrateRelease {
        schema: SUBSTRATE_RELEASE_SCHEMA.into(),
        kind: SUBSTRATE_RELEASE_KIND.into(),
        catalog_namespace: spec.binding.catalog_namespace.clone(),
        bundle_publication_policy_section_digest: spec
            .binding
            .bundle_publication_policy_section_digest
            .clone(),
        trust_epoch: spec.binding.trust_epoch,
        substrate_image_digest: spec.substrate_image_digest.to_owned(),
        substrate_protocol: spec.substrate_protocol,
        target: spec.target.clone(),
        substrate_build_accepted_result_hash: accepted_hash.clone(),
        substrate_build_receipt_hash: receipt_hash,
        selected_substrate_product_identity: "substrate".into(),
        selected_substrate_product_witness: witness.clone(),
        qualification_evidence_hashes: vec![qualification],
        core_generation_hash,
        core_generation_attestation_hash,
    };
    let release_hash = put(cas, &release.to_value()?)?;
    let release_attestation_hash = put(
        cas,
        &spec
            .publisher
            .attest(&release_hash, SUBSTRATE_RELEASE_CLAIM)?
            .to_value(),
    )?;
    let set = BundleSet {
        schema: BUNDLE_SET_SCHEMA.into(),
        kind: BUNDLE_SET_KIND.into(),
        set_name: spec.set_name.to_owned(),
        target: spec.target.clone(),
        substrate_protocol: spec.substrate_protocol,
        substrate_release_attestation_hash: release_attestation_hash,
        entries,
        migration_requirement: MigrationRequirement::None,
    };
    let set_hash = put(cas, &set.to_value()?)?;
    let set_attestation_hash = put(
        cas,
        &spec
            .publisher
            .attest(&set_hash, BUNDLE_SET_RELEASE_CLAIM)?
            .to_value(),
    )?;
    let snapshot = BundleCatalogSnapshot {
        schema: BUNDLE_CATALOG_SNAPSHOT_SCHEMA.into(),
        kind: BUNDLE_CATALOG_SNAPSHOT_KIND.into(),
        publisher: format!("fp:{}", spec.publisher.fingerprint()),
        bundle_channels: vec![],
        set_channels: vec![SetCatalogChannel {
            set_name: spec.set_name.to_owned(),
            channel: "stable".into(),
            set_attestation_hash: set_attestation_hash.clone(),
        }],
    };
    let snapshot_hash = put(cas, &snapshot.to_value()?)?;
    let publication = BundleCatalogPublication {
        schema: BUNDLE_CATALOG_PUBLICATION_SCHEMA.into(),
        kind: BUNDLE_CATALOG_PUBLICATION_KIND.into(),
        catalog_namespace: spec.binding.catalog_namespace.clone(),
        snapshot_hash: snapshot_hash.clone(),
        previous_publication_attestation_hash: spec.previous_publication_attestation_hash.clone(),
        sequence: spec.sequence,
    };
    let publication_hash = put(cas, &publication.to_value()?)?;
    let publication_attestation_hash = put(
        cas,
        &spec
            .publisher
            .attest(&publication_hash, BUNDLE_CATALOG_RELEASE_CLAIM)?
            .to_value(),
    )?;
    Ok(PublishedSet {
        coordinate: ResolvedSetCoordinate {
            catalog_publication_attestation_hash: publication_attestation_hash,
            catalog_publication_hash: publication_hash,
            catalog_snapshot_hash: snapshot_hash,
            set_attestation_hash,
            set_hash,
        },
        set,
        generation_hashes,
    })
}
