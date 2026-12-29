//! A real, node-signed product witness planted on a test node.
//!
//! The witness is published the way a capture publishes it: its manifest and
//! blob are in the content store, and the signed attestation is stored with the
//! witness index. No producer thread or capsule exists, so only the read,
//! import and accept paths of a retained product can use it.

use ryeos_app::state::AppState;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;
use ryeos_state::external_content::products::publication::{
    ProductCaptureCoordinate, publish_product_witness,
};
use ryeos_state::external_content::products::{
    PRODUCT_DECLARATIONS_SCHEMA, ProductBounds, ProductCaptureEvidence, ProductDeclaration,
    ProductDeclarations, ProductProducerAdmission, ProductShape, ProductStorage,
};
use serde_json::json;

/// The bytes of the planted product's one file.
pub const PLANTED_PRODUCT_BYTES: &[u8] = b"exact input";

/// What [`plant_product_witness`] published.
pub struct PlantedProductWitness {
    /// The hash of the node-signed witness attestation.
    pub witness_hash: String,
    /// The hash of the product's content manifest.
    pub manifest_hash: String,
    pub evidence: ProductCaptureEvidence,
}

fn producer() -> ProductProducerAdmission {
    ProductProducerAdmission {
        canonical_ref: "graph:test/build".to_owned(),
        effective_definition_digest: "1".repeat(64),
        exact_program_hash: "2".repeat(64),
        producer_project_snapshot_hash: "3".repeat(64),
        launch_authority_digest: "4".repeat(64),
        admitted_parameters_digest: "5".repeat(64),
    }
}

/// Publish one small content-tier product witness owned by `owner_principal`
/// (the witness records it as the owner), signed by the node's identity. The
/// node's policy must hold the object-closure section.
pub fn plant_product_witness(
    state: &AppState,
    owner_principal: &str,
    chain_root_id: &str,
    thread_id: &str,
) -> PlantedProductWitness {
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let blob = cas.store_blob(PLANTED_PRODUCT_BYTES).unwrap();
    let kind = ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND;
    let manifest_hash = cas
        .store_object(&json!({
            "kind": kind,
            "schema": ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
            "entries": [{
                "path": "content", "kind": "file", "mode": 493,
                "blob_hash": blob, "size": PLANTED_PRODUCT_BYTES.len(),
            }],
            "entry_count": 1,
            "total_bytes": PLANTED_PRODUCT_BYTES.len(),
        }))
        .unwrap();
    let declaration = ProductDeclaration {
        name: "runtime".to_owned(),
        source: ryeos_state::external_content::products::ProductSource::RetainedProject {},
        path: "products/runtime".to_owned(),
        shape: ProductShape::Tree,
        storage: ProductStorage::Content,
        required: true,
        bounds: ProductBounds {
            maximum_entries: 16,
            maximum_depth: 4,
            maximum_file_bytes: 1024,
            maximum_total_bytes: 4096,
        },
        expected_manifest_hash: None,
    };
    let declarations = ProductDeclarations {
        schema: PRODUCT_DECLARATIONS_SCHEMA.to_owned(),
        output_roots: Vec::new(),
        products: vec![declaration.clone()],
    };
    let evidence = ProductCaptureEvidence {
        schema: ryeos_state::external_content::products::PRODUCT_CAPTURE_EVIDENCE_SCHEMA,
        owner_principal: owner_principal.to_owned(),
        chain_root_id: chain_root_id.to_owned(),
        thread_id: thread_id.to_owned(),
        admitted_launch_capsule_hash: "a".repeat(64),
        root_producer: producer(),
        producer: producer(),
        result_project_snapshot_hash: "b".repeat(64),
        workspace_output_capture_hash: None,
        producer_partition_identity: None,
        recipe_binding: "product_recipe".to_owned(),
        recipe_purpose:
            ryeos_state::external_content::products::ProductRecipePurpose::GeneralProductV1,
        recipe_ref: "config:test/products".to_owned(),
        recipe_raw_content_digest: "c".repeat(64),
        declarations_hash: declarations.content_hash().unwrap(),
        declarations,
        relationships:
            ryeos_state::external_content::products::composition::ProductRelationships::empty(),
        declaration,
        capture_policy_digest: "d".repeat(64),
        manifest_hash: manifest_hash.clone(),
        manifest_kind: kind.to_owned(),
        entry_count: 1,
        total_bytes: PLANTED_PRODUCT_BYTES.len() as u64,
    };
    let signer = NodeIdentitySigner::from_identity(&state.identity);
    let attestation = evidence
        .sign_attestation(&signer, "2026-09-07T00:00:00Z".to_owned())
        .unwrap();
    let witness_hash = publish_product_witness(
        &authority,
        &ProductCaptureCoordinate::from_evidence(&evidence).unwrap(),
        &attestation,
        state
            .node_policy
            .require::<NodeObjectClosurePolicy>()
            .unwrap()
            .closure_limits()
            .unwrap(),
        &signer,
        &guard,
    )
    .unwrap()
    .witness
    .attestation_hash;
    drop(guard);
    PlantedProductWitness {
        witness_hash,
        manifest_hash,
        evidence,
    }
}

/// Publish a node-signed product qualification whose product belongs to
/// `owner_principal` and return its attestation hash. The qualification is
/// structurally valid; its probes, verifier realization and witness are not
/// held on the node, so only owner reads and the gate can use it.
pub fn plant_product_qualification(state: &AppState, owner_principal: &str) -> String {
    let evidence =
        ryeos_state::external_content::products::qualification::test_support::product_qualification_evidence(
            owner_principal,
        )
        .unwrap();
    let signer = NodeIdentitySigner::from_identity(&state.identity);
    let attestation = evidence
        .sign_attestation(
            &signer,
            "2026-09-07T00:00:00Z".to_owned(),
            Some("2099-01-01T00:00:00Z".to_owned()),
        )
        .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let hash = authority
        .cas_store()
        .unwrap()
        .store_object(&attestation.to_value())
        .unwrap();
    drop(guard);
    hash
}
