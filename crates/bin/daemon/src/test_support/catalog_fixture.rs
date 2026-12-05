//! A signed bundle catalog on a running test daemon.
//!
//! Two halves, used at different times:
//!
//! * [`plant_catalog_authority`] runs in a harness `plant` closure, before the
//!   node's initialization is sealed. It rewrites the node's signed
//!   `bundle_publication` policy member so it names one catalog entry per
//!   [`CatalogAuthority`] (namespace, publisher key, authorized uploaders) and
//!   pins each publisher key in the node's signer registry, so the node can
//!   both admit catalogs for that namespace and verify attestations signed by
//!   that publisher. The member goes through the node's real policy load.
//! * [`publish_test_catalog`] runs against the started daemon. It builds a
//!   catalog publication chain, uploads it through `bundle-catalog/upload` and
//!   admits it through `bundle-catalog/publish`, the services in front of
//!   `ryeos_app::bundle_publication::catalog::publish_catalog`, which verifies
//!   the whole chain and advances the catalog head.
//!
//! The chain, every object signed or content-addressed exactly as the
//! publisher contract states:
//!
//! ```text
//! catalog publication attestation (publisher-signed)
//!   -> catalog publication (sequence, predecessor)
//!     -> catalog snapshot (one set channel)
//!       -> set attestation (publisher-signed)
//!         -> bundle set
//!           -> substrate release attestation (publisher-signed)
//!             -> substrate release -> build receipt, accepted build result
//!           -> generation attestation (publisher-signed)
//!             -> bundle generation -> content manifests, item source,
//!                payload ownership, publisher materialization result,
//!                accepted product results
//! ```
//!
//! The catalog, set, substrate release and generation attestations are real
//! signatures by the publisher key. The objects beneath the generation and the
//! substrate release (content manifests, accepted build results, the witness
//! attestations over them) are structurally valid and linked as the closure
//! walk requires, but they are not the output of a build or a qualification:
//! a consumer that verifies release evidence, rather than the catalog
//! coordinate, would refuse them.
//!
//! Publisher identity on a publishing node: `publish_catalog` verifies the
//! catalog attestation against the node's state-authority trust store, which a
//! live daemon fills with the node's own identity key only. A node that
//! publishes catalogs therefore names its own node key as the namespace's
//! publisher. A node that only consumes catalogs (a puller) names any pinned
//! publisher key.

use anyhow::{Context as _, Result, ensure};
use base64::Engine as _;
use lillux::crypto::{Signer as _, SigningKey, VerifyingKey};
use ryeos_state::objects::Attestation;
use serde_json::{Value, json};

use super::DaemonHarness;
pub use super::catalog_policy_fixture::{
    CatalogAuthority, catalog_policy_entry, plant_catalog_authority,
};

// The closed identities a catalog policy entry and its attestations carry.
// They mirror the publisher contract's constants; the daemon crate does not
// depend on the contract crate, so a drift shows as a policy or verification
// refusal on the first run.
const GENERATION_CLAIM: &str = "ryeos.bundle-generation.release.v1";
const SET_CLAIM: &str = "ryeos.bundle-set.release.v1";
const SUBSTRATE_CLAIM: &str = "ryeos.substrate-release.v1";
const CATALOG_CLAIM: &str = "ryeos.bundle-catalog-publication.v1";
const PUBLICATION_POLICY: &str = "ryeos.bundle-publication.v1";
/// The attestations carry no expiry, so one fixed issue instant keeps the
/// chain a pure function of its inputs.
const ISSUED_AT: &str = "2026-01-01T00:00:00Z";
/// The one bundle every fixture set carries.
const BUNDLE_NAME: &str = "core";

fn digest(label: &str) -> String {
    lillux::sha256_hex(label.as_bytes())
}

fn object_hash(value: &Value) -> Result<String> {
    Ok(lillux::sha256_hex(
        lillux::canonical_json(value)?.as_bytes(),
    ))
}

/// Which catalog `publish_test_catalog` builds.
pub struct TestCatalogSpec<'a> {
    /// The signing identity: signs every release attestation of the chain.
    /// It must be the key the node's policy names for `namespace`.
    pub publisher: &'a SigningKey,
    /// Catalog namespace; the node's policy must authorize it.
    pub namespace: &'a str,
    /// The set the snapshot lists.
    pub set_name: &'a str,
    /// The channel the snapshot lists the set under.
    pub channel: &'a str,
    /// Authored version of the set's one bundle. Catalogs published with
    /// different labels carry different sets.
    pub release_label: &'a str,
    /// The catalog this one succeeds, or `None` for the genesis publication.
    /// A successor is sequence `previous.sequence + 1` and names `previous`
    /// as its predecessor.
    pub previous: Option<&'a PublishedTestCatalog>,
}

/// The refs of a catalog the node admitted.
#[derive(Debug, Clone)]
pub struct PublishedTestCatalog {
    pub catalog_namespace: String,
    pub set_name: String,
    pub channel: String,
    /// The catalog head: the publisher's attestation of the publication.
    pub catalog_publication_attestation_hash: String,
    pub catalog_publication_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_attestation_hash: String,
    pub set_hash: String,
    /// The publication's own sequence (0 for genesis).
    pub sequence: u64,
    /// Every object of the closure, in upload order.
    pub object_hashes: Vec<String>,
    /// Every blob of the closure.
    pub blob_hashes: Vec<String>,
}

impl PublishedTestCatalog {
    /// The exact coordinate a channel pointer for this catalog names.
    pub fn pointer_coordinate(&self) -> ryeos_engine::trust::ChannelPointerCoordinate {
        ryeos_engine::trust::ChannelPointerCoordinate {
            catalog_publication_attestation_hash: self.catalog_publication_attestation_hash.clone(),
            catalog_publication_hash: self.catalog_publication_hash.clone(),
            catalog_snapshot_hash: self.catalog_snapshot_hash.clone(),
            set_attestation_hash: self.set_attestation_hash.clone(),
            set_hash: self.set_hash.clone(),
        }
    }

    /// A catalog channel pointer for this catalog's set and channel, signed
    /// by `publisher`, at this catalog's own sequence and valid for a day.
    pub fn signed_channel_pointer(
        &self,
        publisher: &SigningKey,
    ) -> Result<ryeos_engine::trust::SignedCatalogChannelPointer> {
        let not_after =
            lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 86_400);
        ryeos_engine::trust::SignedCatalogChannelPointer::sign(
            ryeos_engine::trust::CatalogChannelPointerBody::new(
                &self.catalog_namespace,
                &self.set_name,
                &self.channel,
                self.pointer_coordinate(),
                self.sequence,
                &not_after,
            ),
            publisher,
        )
        .map_err(|refusal| anyhow::anyhow!("sign the channel pointer: {refusal}"))
    }
}

/// Signs release attestations with a key held in the test process.
struct KeySigner {
    key: SigningKey,
    fingerprint: String,
}

impl KeySigner {
    fn new(key: &SigningKey) -> Self {
        Self {
            key: key.clone(),
            fingerprint: lillux::crypto::fingerprint(&key.verifying_key()),
        }
    }
}

impl ryeos_state::signer::Signer for KeySigner {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.key.sign(data).to_bytes().to_vec()
    }

    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
}

/// The objects built so far, in the order they were added.
#[derive(Default)]
struct Objects(Vec<Value>);

impl Objects {
    fn put(&mut self, value: Value) -> Result<String> {
        let hash = object_hash(&value)?;
        self.0.push(value);
        Ok(hash)
    }

    fn attest(
        &mut self,
        signer: &KeySigner,
        subject: &str,
        claim: &str,
        evidence: Value,
    ) -> Result<String> {
        let attestation = Attestation::unsigned(
            subject.to_owned(),
            claim.to_owned(),
            PUBLICATION_POLICY.to_owned(),
            ISSUED_AT.to_owned(),
            None,
            evidence,
        )
        .sign(signer)?;
        self.put(attestation.to_value())
    }
}

struct BuiltCatalog {
    objects: Vec<Value>,
    blobs: Vec<Vec<u8>>,
    catalog: PublishedTestCatalog,
}

fn manifest(path: &str, blob: &[u8]) -> Value {
    json!({
        "schema": "ryeos.external_content.tree.v2",
        "kind": "external_content_manifest",
        "entries": [{
            "path": path,
            "kind": "file",
            "mode": 0o644,
            "blob_hash": lillux::sha256_hex(blob),
            "size": blob.len(),
        }],
        "entry_count": 1,
        "total_bytes": blob.len(),
    })
}

fn accepted_result(owner: &str, product: &str, witness: &str, label: &str) -> Value {
    json!({
        "schema": "ryeos.product_build_accepted_result.v1",
        "kind": "product_build_accepted_result",
        "owner_principal": format!("fp:{owner}"),
        "producer_ref": "directive:build/example",
        "producer_project_snapshot_hash": digest(&format!("{label} snapshot")),
        "producer_effective_definition_digest": digest(&format!("{label} definition")),
        "producer_parameters_digest": digest(&format!("{label} parameters")),
        "producer_partition_identity": digest(&format!("{label} partition")),
        "products": [{
            "product_name": product,
            "witness_hash": witness,
            "qualification_hash": null,
        }],
    })
}

/// The whole chain `spec` names, as objects and blobs, with the refs a node
/// reports once it admits it. Pure: nothing here touches a daemon.
fn build_catalog(spec: &TestCatalogSpec<'_>) -> Result<BuiltCatalog> {
    let signer = KeySigner::new(spec.publisher);
    let publisher = signer.fingerprint.clone();
    let portable = json!({"kind": "portable"});
    let mut objects = Objects::default();

    // Content: two small trees and the one blob each carries.
    let input_blob = b"fixture input\n".to_vec();
    let output_blob = format!("fixture output {}\n", spec.release_label).into_bytes();
    let input_manifest = objects.put(manifest("input", &input_blob))?;
    let output_manifest = objects.put(manifest("output", &output_blob))?;
    let item_source = objects.put(json!({
        "kind": "item_source",
        "item_ref": ".ryeos/manifest.yaml",
        "content_blob_hash": lillux::sha256_hex(&output_blob),
        "integrity": format!("ed25519:{publisher}"),
        "signature_info": null,
        "mode": null,
    }))?;
    let ownership = objects.put(json!({
        "schema": "ryeos.bundle_payload_ownership.v2",
        "kind": "bundle_payload_ownership",
        "host_packages": [],
        "no_default_features_packages": [],
        "feature_implications": {},
        "data_only_bundles": [BUNDLE_NAME],
        "host_only_bundles": [],
        "bundles": [],
    }))?;

    // The bundle generation and what it names.
    let product_witness = objects.attest(
        &signer,
        &output_manifest,
        "fixture.product-witness",
        json!({"role": "unsigned-product"}),
    )?;
    let signed_witness = objects.attest(
        &signer,
        &output_manifest,
        "fixture.product-witness",
        json!({"role": "signed-product"}),
    )?;
    let accepted_product = objects.put(accepted_result(
        &publisher,
        "bundle",
        &product_witness,
        "product",
    ))?;
    let accepted_capture = objects.put(accepted_result(
        &publisher,
        "bundle",
        &signed_witness,
        "capture",
    ))?;
    let materialization = objects.put(json!({
        "schema": "ryeos.publisher_materialization_result.v1",
        "kind": "publisher_materialization_result",
        "accepted_product_result_hash": accepted_product,
        "selected_product_identity": "bundle",
        "selected_product_witness": product_witness,
        "input_content_manifest_hash": input_manifest,
        "output_content_manifest_hash": output_manifest,
        "output_manifest_item_hash": item_source,
        "publisher_fingerprint": publisher,
        "publisher_tool_effective_definition_digest": digest("publisher tool definition"),
        "publisher_tool_artifact_identity_hash": digest("publisher tool artifact"),
        "mutation_contract": "ryeos_bundle_sign_v1",
    }))?;
    let generation = objects.put(json!({
        "schema": "ryeos.bundle_generation.v1",
        "kind": "bundle_generation",
        "bundle_name": BUNDLE_NAME,
        "authored_version": spec.release_label,
        "content_manifest_hash": output_manifest,
        "manifest_item_hash": item_source,
        "target": portable,
        "build_profile": "release",
        "substrate_protocol": 1,
        "bundle_manifest_format": "ryeos.bundle-manifest/v1",
        "accepted_product_result_hash": accepted_product,
        "selected_product_identity": "bundle",
        "selected_product_witness": product_witness,
        "publisher_materialization_result_hash": materialization,
        "accepted_capture_result_hash": accepted_capture,
        "selected_signed_product_identity": "bundle",
        "selected_signed_product_witness": signed_witness,
        "payload_ownership_hash": ownership,
        "source_snapshot_hash": null,
        "qualification_evidence_hashes": [],
        "provenance_hash": null,
        "sbom_hash": null,
    }))?;
    let generation_attestation =
        objects.attest(&signer, &generation, GENERATION_CLAIM, json!({}))?;

    // The substrate release that carries the generation as Core.
    let image_digest = format!("sha256:{}", digest("substrate image"));
    let receipt = objects.put(json!({
        "schema": "ryeos.substrate_build_receipt.v1",
        "kind": "substrate_build_receipt",
        "substrate_image_digest": image_digest,
        "substrate_protocol": 1,
        "target": portable,
        "core_generation_hash": generation,
    }))?;
    let substrate_witness = objects.attest(
        &signer,
        &receipt,
        "fixture.product-witness",
        json!({"role": "substrate-product"}),
    )?;
    let substrate_qualification = objects.attest(
        &signer,
        &receipt,
        "fixture.qualification-witness",
        json!({"role": "substrate-qualification"}),
    )?;
    let substrate_build = objects.put(accepted_result(
        &publisher,
        "substrate",
        &substrate_witness,
        "substrate",
    ))?;
    let substrate_release = objects.put(json!({
        "schema": "ryeos.substrate_release.v1",
        "kind": "substrate_release",
        "catalog_namespace": spec.namespace,
        "bundle_publication_policy_section_digest": digest("policy section"),
        "trust_epoch": 1,
        "substrate_image_digest": image_digest,
        "substrate_protocol": 1,
        "target": portable,
        "substrate_build_accepted_result_hash": substrate_build,
        "substrate_build_receipt_hash": receipt,
        "selected_substrate_product_identity": "substrate",
        "selected_substrate_product_witness": substrate_witness,
        "qualification_evidence_hashes": [substrate_qualification],
        "core_generation_hash": generation,
        "core_generation_attestation_hash": generation_attestation,
    }))?;
    let substrate_attestation =
        objects.attest(&signer, &substrate_release, SUBSTRATE_CLAIM, json!({}))?;

    // The set, the catalog snapshot that lists it, and the publication.
    let set = objects.put(json!({
        "schema": "ryeos.bundle_set.v1",
        "kind": "bundle_set",
        "set_name": spec.set_name,
        "target": portable,
        "substrate_protocol": 1,
        "substrate_release_attestation_hash": substrate_attestation,
        "entries": [{
            "bundle_name": BUNDLE_NAME,
            "generation_hash": generation,
            "publisher_attestation_hash": generation_attestation,
        }],
        "migration_requirement": "none",
    }))?;
    let set_attestation = objects.attest(&signer, &set, SET_CLAIM, json!({}))?;
    let snapshot = objects.put(json!({
        "schema": "ryeos.bundle_catalog_snapshot.v1",
        "kind": "bundle_catalog_snapshot",
        "publisher": format!("fp:{publisher}"),
        "bundle_channels": [],
        "set_channels": [{
            "set_name": spec.set_name,
            "channel": spec.channel,
            "set_attestation_hash": set_attestation,
        }],
    }))?;
    let sequence = spec.previous.map_or(0, |previous| previous.sequence + 1);
    let publication = objects.put(json!({
        "schema": "ryeos.bundle_catalog_publication.v1",
        "kind": "bundle_catalog_publication",
        "catalog_namespace": spec.namespace,
        "snapshot_hash": snapshot,
        "previous_publication_attestation_hash": spec
            .previous
            .map(|previous| previous.catalog_publication_attestation_hash.clone()),
        "sequence": sequence,
    }))?;
    let attestation = objects.attest(&signer, &publication, CATALOG_CLAIM, json!({}))?;

    let object_hashes = objects
        .0
        .iter()
        .map(object_hash)
        .collect::<Result<Vec<_>>>()?;
    let blobs = vec![input_blob, output_blob];
    let blob_hashes = blobs.iter().map(|blob| lillux::sha256_hex(blob)).collect();
    Ok(BuiltCatalog {
        objects: objects.0,
        blobs,
        catalog: PublishedTestCatalog {
            catalog_namespace: spec.namespace.to_owned(),
            set_name: spec.set_name.to_owned(),
            channel: spec.channel.to_owned(),
            catalog_publication_attestation_hash: attestation,
            catalog_publication_hash: publication,
            catalog_snapshot_hash: snapshot,
            set_attestation_hash: set_attestation,
            set_hash: set,
            sequence,
            object_hashes,
            blob_hashes,
        },
    })
}

async fn call(harness: &DaemonHarness, service: &str, params: Value) -> Result<Value> {
    let (status, body) = harness
        .post_execute(service, ".", params)
        .await
        .with_context(|| format!("post {service}"))?;
    ensure!(status.is_success(), "{service} answered {status}: {body:#}");
    Ok(body["result"].clone())
}

/// Publish a signed catalog on the running node `harness`, through the
/// production path: `bundle-catalog/upload` stores the closure in a durable
/// upload session, and `bundle-catalog/publish` runs
/// `publish_catalog`, which verifies the publisher attestations against the
/// node's policy and trust, the complete closure and the exact predecessor
/// fence, then advances the catalog head.
///
/// The harness's operator key makes both calls, so its fingerprint must be in
/// the namespace's `authorized_uploaders`, and `spec.publisher` must be the
/// publisher the node's policy names (see [`plant_catalog_authority`] and the
/// module doc). A genesis catalog needs `previous: None`; a successor names
/// the catalog the node currently holds as head.
///
/// Returns the refs a test asserts on: the catalog publication attestation
/// hash (the head), the catalog publication, snapshot, set attestation and set
/// hashes, the publication sequence, and every object and blob hash of the
/// closure.
pub async fn publish_test_catalog(
    harness: &DaemonHarness,
    spec: &TestCatalogSpec<'_>,
) -> Result<PublishedTestCatalog> {
    let built = build_catalog(spec)?;
    let expected_head = spec
        .previous
        .map(|previous| previous.catalog_publication_attestation_hash.clone());
    let uploaded = call(
        harness,
        "service:bundle-catalog/upload",
        json!({
            "catalog_namespace": spec.namespace,
            "expected_catalog_head": expected_head,
            "objects": built.objects,
            "blobs_base64": built
                .blobs
                .iter()
                .map(|blob| base64::engine::general_purpose::STANDARD.encode(blob))
                .collect::<Vec<_>>(),
        }),
    )
    .await?;
    ensure!(
        uploaded["object_hashes"] == json!(built.catalog.object_hashes),
        "the node stored other objects than the fixture built: {uploaded:#}"
    );
    let session = uploaded["upload_session_id"]
        .as_str()
        .with_context(|| format!("the upload named no session: {uploaded:#}"))?;
    let outcome = call(
        harness,
        "service:bundle-catalog/publish",
        json!({
            "catalog_namespace": spec.namespace,
            "candidate_publication_attestation_hash":
                built.catalog.catalog_publication_attestation_hash,
            "expected_catalog_head": expected_head,
            "upload_session_id": session,
        }),
    )
    .await?;
    ensure!(
        outcome["catalog_publication_attestation_hash"]
            == json!(built.catalog.catalog_publication_attestation_hash)
            && outcome["sequence"] == json!(built.catalog.sequence),
        "the node admitted another catalog than the fixture built: {outcome:#}"
    );
    Ok(built.catalog)
}
