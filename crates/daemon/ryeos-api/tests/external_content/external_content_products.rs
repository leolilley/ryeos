//! Application acceptance of previously published product testimony.
//!
//! Fixtures contain actual node-signed product witnesses and their retained
//! bytes, deliberately without historical thread/capsule objects. They exercise
//! the durable lookup/import contract, not admission or first-time capture of a
//! producer. A full producer launch must qualify that separate boundary.
use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use ryeos_api::handlers::{
    external_content_import, external_content_products, product_qualification_launch,
};
use ryeos_app::external_content::products::ProductRequest;
use ryeos_app::external_content::{ImportRequest, RetainedProductImportRequest};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, NodeIdentity, WildcardPolicy};
use ryeos_node_runtime::node_policy::sections::external_content::{
    ContentTierLimits, ExternalContentImportLimits, ExternalContentImportPolicyRecord,
    ManagedExternalContentPolicy,
};
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;
use ryeos_state::external_content::products::publication::{
    ProductCaptureCoordinate, publish_product_witness,
};
use ryeos_state::external_content::products::{
    PRODUCT_DECLARATIONS_SCHEMA, ProductBounds, ProductCaptureEvidence, ProductDeclaration,
    ProductDeclarations, ProductProducerAdmission, ProductShape, ProductStorage,
};
use serde_json::{Value, json};

const ROOT: &str = "T-00000000-0000-0000-0000-000000000001";
const TERMINAL: &str = "T-00000000-0000-0000-0000-000000000002";
const PRODUCT_BYTES: &[u8] = b"exact input";
const REMOTE_ORIGIN: &str = "site:product-source";

/// Fields drop in declaration order: the application, then the owner that
/// closes its Store, then the directory.
struct Fixture {
    state: Arc<AppState>,
    context: HandlerContext,
    evidence: ProductCaptureEvidence,
    witness_hash: String,
    _store_owner: ryeos_app::test_support::TestStateStore,
    _directory: tempfile::TempDir,
}

fn fixture(large_tier: bool, import_ceiling: u64, publish: bool) -> Fixture {
    fixture_with_remote_owner(large_tier, import_ceiling, publish, false)
}

fn fixture_with_remote_owner(
    large_tier: bool,
    import_ceiling: u64,
    publish: bool,
    remote_owner: bool,
) -> Fixture {
    build_fixture(
        large_tier,
        import_ceiling,
        publish,
        remote_owner,
        LargeObjectState::None,
    )
}

/// How the fixture's large-content manifest relates to the large-object
/// store. `None` keeps the ordinary single-blob entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LargeObjectState {
    None,
    /// The manifest names a large object that is resident with its sidecar.
    Resident,
    /// The manifest names a large object that was never stored locally.
    Absent,
    /// The object is resident but the manifest commits to a different chunk
    /// trail than the stored sidecar.
    SidecarMismatch,
}

const LARGE_OBJECT_BYTES: &[u8] = b"0123456789abcdefXYZ";
/// The smallest chunk size a large-content manifest admits; the payload is a
/// few bytes, so the chunk trail has exactly one hash.
const LARGE_OBJECT_CHUNK_BYTES: u64 = ryeos_state::objects::MIN_LARGE_CONTENT_CHUNK_BYTES;

/// Ingest `LARGE_OBJECT_BYTES` into the large-object store under `runtime`
/// with the smallest admitted chunk size and return its manifest entry.
fn ingest_large_object(
    runtime: &lillux::PinnedDirectory,
    scratch: &std::path::Path,
) -> ryeos_state::objects::ExternalLargeContentManifestEntry {
    let store = ryeos_state::large_object_store::LargeObjectStore::open_with_chunk_bytes(
        runtime,
        LARGE_OBJECT_CHUNK_BYTES,
    )
    .unwrap();
    std::fs::create_dir_all(scratch).unwrap();
    std::fs::write(scratch.join("payload.bin"), LARGE_OBJECT_BYTES).unwrap();
    let directory = lillux::PinnedDirectory::open(scratch).unwrap().unwrap();
    let file = directory
        .open_regular(std::ffi::OsStr::new("payload.bin"), false)
        .unwrap()
        .unwrap();
    let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
        file: lillux::pinned_regular_file_identity(&file).unwrap(),
        size: LARGE_OBJECT_BYTES.len() as u64,
    };
    let ingested = store
        .ingest_open_regular(file, source_identity, "payload.bin", None)
        .unwrap();
    ryeos_state::objects::ExternalLargeContentManifestEntry {
        path: "content".to_owned(),
        kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
        mode: Some(493),
        blob_hash: None,
        file_sha256: Some(ingested.file_sha256),
        size: Some(ingested.size),
        chunk_size: Some(ingested.chunk_size),
        chunk_hashes: ingested.chunk_hashes,
        target: None,
    }
}

fn build_fixture(
    large_tier: bool,
    import_ceiling: u64,
    publish: bool,
    remote_owner: bool,
    large_object: LargeObjectState,
) -> Fixture {
    build_fixture_with_remote_owner(
        large_tier,
        import_ceiling,
        publish,
        remote_owner,
        large_object,
        true,
    )
}

/// As [`build_fixture`]; `remote_owner_is_operator` decides whether the
/// remote owner's key is an active Operator-role signer here. Otherwise the
/// remote key acts for its own principal and is no operator.
fn build_fixture_with_remote_owner(
    large_tier: bool,
    import_ceiling: u64,
    publish: bool,
    remote_owner: bool,
    large_object: LargeObjectState,
    remote_owner_is_operator: bool,
) -> Fixture {
    assert!(large_tier || large_object == LargeObjectState::None);
    let (directory, store_owner, mut state) = test_state::build_test_state();
    let closure = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()
        .unwrap()
        .clone();
    state.node_policy = Arc::new(
        ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
            Arc::new(closure),
            Arc::new(ExternalContentImportPolicyRecord {
                schema: ryeos_node_runtime::node_policy::sections::external_content::EXTERNAL_CONTENT_POLICY_SCHEMA,
                declared_roots: std::collections::BTreeMap::new(),
                roots: Default::default(),
                limits: ExternalContentImportLimits {
                    max_depth: 4,
                    max_entries: 16,
                    max_file_bytes: import_ceiling.min(1024),
                    max_total_bytes: import_ceiling,
                    store_budget_bytes: 8192,
                    minimum_free_bytes: 1,
                },
                content_tier: ContentTierLimits{
                    max_entries: 8,
                    max_file_bytes: 1024,
                    max_total_bytes: 1024,
                    max_manifest_bytes: 4096,
                },
                managed_activation: ManagedExternalContentPolicy {
                    enabled: false,
                    limits: None,
                },
            }),
        ]),
    );
    let local_operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let operator = if remote_owner {
        NodeIdentity::create(&directory.path().join("source-operator.pem")).unwrap()
    } else {
        local_operator.clone()
    };
    if remote_owner {
        assert_ne!(operator.fingerprint(), local_operator.fingerprint());
        if remote_owner_is_operator {
            // A remote principal is an operator here only as an active
            // Operator-role signer.
            test_state::add_operator_role_signer(
                &mut state,
                operator.signing_key(),
                ryeos_engine::trust::SignerStatus::Active,
            );
        }
    }
    let scopes = vec![
        "ryeos.execute.service.external-content/capture-product".to_owned(),
        "ryeos.execute.service.external-content/import-retained-product".to_owned(),
        "ryeos.execute.service.external-content/product".to_owned(),
        "ryeos.execute.service.external-content/launch-product-qualification".to_owned(),
        "ryeos.execute.service.external-content/launch-content-qualification".to_owned(),
    ];
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("product test operator", &scopes),
        "2026-09-07T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &state.identity,
        WildcardPolicy::Reject,
        false,
        remote_owner.then_some(REMOTE_ORIGIN),
        false,
    )
    .unwrap();
    let context = HandlerContext::new_with_authority(
        operator.principal_id(),
        scopes,
        true,
        Some(if remote_owner {
            AuthorizedKeyPrincipalClass::RemotePrincipal
        } else {
            AuthorizedKeyPrincipalClass::LocalClient
        }),
        remote_owner.then(|| REMOTE_ORIGIN.to_owned()),
    );
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let blob = cas.store_blob(PRODUCT_BYTES).unwrap();
    let (kind, schema, storage) = if large_tier {
        (
            ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
            ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA,
            ProductStorage::LargeContent,
        )
    } else {
        (
            ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
            ProductStorage::Content,
        )
    };
    let (entry, payload_len) = if large_object == LargeObjectState::None {
        (
            json!({
                "path": "content", "kind": "file", "mode": 493,
                "blob_hash": blob, "size": PRODUCT_BYTES.len(),
            }),
            PRODUCT_BYTES.len(),
        )
    } else {
        // An absent object is ingested into a scratch runtime so the manifest
        // names a real digest that this node's store never received.
        let scratch = directory.path().join("large-source");
        let mut entry = if large_object == LargeObjectState::Absent {
            let other =
                lillux::PinnedDirectory::open_or_create(&directory.path().join("other")).unwrap();
            ingest_large_object(&other, &scratch)
        } else {
            ingest_large_object(authority.runtime_directory(), &scratch)
        };
        if large_object == LargeObjectState::SidecarMismatch {
            entry.chunk_hashes[0] = "e".repeat(64);
        }
        (
            serde_json::to_value(&entry).unwrap(),
            LARGE_OBJECT_BYTES.len(),
        )
    };
    let manifest_hash = cas
        .store_object(&json!({
            "kind": kind,
            "schema": schema,
            "entries": [entry],
            "entry_count": 1,
            "total_bytes": payload_len,
        }))
        .unwrap();
    let declaration = ProductDeclaration {
        name: "runtime".to_owned(),
        source: ryeos_state::external_content::products::ProductSource::RetainedProject {},
        path: "products/runtime".to_owned(),
        shape: ProductShape::Tree,
        storage,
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
        owner_principal: context.fingerprint.clone(),
        chain_root_id: ROOT.to_owned(),
        thread_id: TERMINAL.to_owned(),
        // Historical coordinates are node testimony. No fake capsule is
        // installed or used to pass first-time producer capture validation.
        admitted_launch_capsule_hash: "a".repeat(64),
        root_producer: ProductProducerAdmission {
            canonical_ref: "graph:test/build".to_owned(),
            effective_definition_digest: "1".repeat(64),
            exact_program_hash: "2".repeat(64),
            producer_project_snapshot_hash: "3".repeat(64),
            launch_authority_digest: "4".repeat(64),
            admitted_parameters_digest: "5".repeat(64),
        },
        producer: ProductProducerAdmission {
            canonical_ref: "graph:test/build".to_owned(),
            effective_definition_digest: "1".repeat(64),
            exact_program_hash: "2".repeat(64),
            producer_project_snapshot_hash: "3".repeat(64),
            launch_authority_digest: "4".repeat(64),
            admitted_parameters_digest: "5".repeat(64),
        },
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
        manifest_hash,
        manifest_kind: kind.to_owned(),
        entry_count: 1,
        total_bytes: payload_len as u64,
    };
    let signer = NodeIdentitySigner::from_identity(&state.identity);
    let attestation = evidence
        .sign_attestation(&signer, "2026-09-07T00:00:00Z".to_owned())
        .unwrap();
    let witness_hash = if publish {
        publish_product_witness(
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
        .attestation_hash
    } else {
        cas.store_object(&attestation.to_value()).unwrap()
    };
    drop(guard);
    Fixture {
        state: Arc::new(state),
        context,
        evidence,
        witness_hash,
        _store_owner: store_owner,
        _directory: directory,
    }
}

fn request() -> ProductRequest {
    ProductRequest {
        chain_root_id: ROOT.to_owned(),
        thread_id: TERMINAL.to_owned(),
        recipe_binding: "product_recipe".to_owned(),
        product_name: "runtime".to_owned(),
    }
}

fn read_request(producing_key: &str) -> ryeos_app::external_content::products::ProductReadRequest {
    ryeos_app::external_content::products::ProductReadRequest {
        producing_key: producing_key.to_owned(),
        chain_root_id: ROOT.to_owned(),
        thread_id: TERMINAL.to_owned(),
        recipe_binding: "product_recipe".to_owned(),
        product_name: "runtime".to_owned(),
    }
}

async fn import(
    fixture: &Fixture,
    witness_hash: &str,
    maximum_bytes: u64,
) -> anyhow::Result<Value> {
    external_content_import::handle(
        ImportRequest::RetainedProduct(RetainedProductImportRequest {
            witness_hash: witness_hash.to_owned(),
            witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            maximum_bytes,
        }),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await
}

#[tokio::test]
async fn published_products_remain_exact_without_historical_threads_and_import_fresh_stages() {
    for large_tier in [false, true] {
        let fixture = fixture(large_tier, 4096, true);
        assert!(
            fixture
                .state
                .state_store
                .get_authoritative_thread_snapshot_with_last_event(ROOT, TERMINAL)
                .unwrap()
                .is_none()
        );
        let observed = external_content_products::get(
            read_request(&fixture.context.fingerprint),
            fixture.context.clone(),
            Arc::clone(&fixture.state),
        )
        .await
        .unwrap();
        assert_eq!(observed["state"], "captured");
        assert_eq!(observed["witness_hash"], fixture.witness_hash);
        assert_eq!(
            observed["evidence"]["producer"],
            serde_json::to_value(&fixture.evidence.producer).unwrap(),
        );
        // The producer thread is gone: a capture needs it and is refused, the
        // read of the published product does not.
        let retried = external_content_products::capture(
            request(),
            fixture.context.clone(),
            Arc::clone(&fixture.state),
        )
        .await
        .unwrap_err();
        assert!(format!("{retried:#}").contains("product producer root does not exist"));
        assert!(import(&fixture, &fixture.witness_hash, 10).await.is_err());
        let first = import(&fixture, &fixture.witness_hash, 11).await.unwrap();
        let second = import(&fixture, &fixture.witness_hash, 11).await.unwrap();
        assert_ne!(first["staging_id"], second["staging_id"]);
        assert_eq!(first["request_digest"], second["request_digest"]);
        assert_eq!(first["manifest_hash"], fixture.evidence.manifest_hash);
        assert_eq!(first["total_bytes"], 11);
        let authority = fixture.state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &fixture.state.config.app_root,
        )
        .unwrap();
        for response in [&first, &second] {
            let stage = authority
                .require_recovery()
                .unwrap()
                .open_durable_cas_upload_admitted(
                    &guard,
                    response["staging_id"].as_str().unwrap(),
                    operator.fingerprint(),
                )
                .unwrap();
            assert!(stage.admitted_target_hash().is_none());
            stage
                .ensure_protects_object(&fixture.evidence.manifest_hash)
                .unwrap();
        }
        assert!(
            fixture
                .state
                .state_store
                .with_state_db(|db| {
                    db.list_generic_head_refs(
                        ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                    )
                })
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn testimony_is_not_a_new_import_grant_under_stricter_current_policy() {
    let fixture = fixture(false, 5, true);
    let observed = external_content_products::get(
        read_request(&fixture.context.fingerprint),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_eq!(observed["witness_hash"], fixture.witness_hash);
    // Historical testimony remains readable; admitting bytes obeys today's
    // narrower policy and the caller's own bound.
    assert!(import(&fixture, &fixture.witness_hash, 11).await.is_err());
    assert!(import(&fixture, &fixture.witness_hash, 5).await.is_err());
}

/// A product another identity's key owns is imported into a stage the caller
/// holds, under the witness's own owner: the service gate decides whether the
/// caller's scope reaches that owner, and the handler never reads the product
/// under the caller's key.
#[tokio::test]
async fn another_identitys_product_imports_into_the_callers_own_stage() {
    let fixture = fixture(false, 4096, true);
    let mut other = fixture.context.clone();
    other.fingerprint = format!("fp:{}", "d".repeat(64));
    let imported = external_content_import::handle(
        ImportRequest::RetainedProduct(RetainedProductImportRequest {
            witness_hash: fixture.witness_hash.clone(),
            witness_source:
                ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            maximum_bytes: 11,
        }),
        other,
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    let staging_id = imported["staging_id"].as_str().unwrap();
    let authority = fixture.state.state_store.pinned_state_authority().unwrap();
    let holder = authority
        .require_recovery()
        .unwrap()
        .durable_cas_upload_owner(staging_id)
        .unwrap();
    assert_eq!(
        holder,
        Some("d".repeat(64)),
        "the new stage is the caller's"
    );
    // A hash that names no published product is a typed refusal, not a read
    // under the caller's key.
    let absent = import(&fixture, &"c".repeat(64), 11).await.unwrap_err();
    assert!(
        format!("{absent:#}").contains("product_witness_absent"),
        "{absent:#}"
    );
}

/// The owner the service gate judges a call that names a real, published
/// witness against: the identity of the key that owns the witness's
/// coordinate, never the caller's. Importing the witness under another key
/// moves nothing: the witness keeps its owner, and the new stage is the
/// importer's.
#[tokio::test]
async fn a_real_product_witness_is_judged_at_the_identity_that_owns_it() {
    use ryeos_app::owner_resolvers::RecordOwner;
    let fixture = fixture(false, 4096, true);
    let key =
        ryeos_app::external_content::product_witness_key(&fixture.state, &fixture.witness_hash)
            .unwrap()
            .expect("a published witness names the key that owns its coordinate");
    let trust = &fixture.state.engine.trust_store;
    let witness_owner = trust.owner_for(&key).unwrap().principal;
    let resolve = ryeos_api::owner_resolvers::registry()
        .get("product_witness")
        .expect("product witnesses have a resolver");
    assert_eq!(
        resolve(&fixture.state, &fixture.witness_hash),
        Ok(RecordOwner::Owned(witness_owner.clone())),
    );
    // The gate's answer for another identity's caller on a real witness is
    // proved through the route in the ryeos-ui real-witness test; this test
    // covers the resolver and that an import leaves the owner alone.
    let stranger = trust
        .owner_for(&format!("fp:{}", "d".repeat(64)))
        .unwrap()
        .principal;
    assert_ne!(stranger, witness_owner);
    // The stranger imports the real witness into its own stage; the witness
    // is still the original owner's.
    let mut other = fixture.context.clone();
    other.fingerprint = format!("fp:{}", "d".repeat(64));
    external_content_import::handle(
        ImportRequest::RetainedProduct(RetainedProductImportRequest {
            witness_hash: fixture.witness_hash.clone(),
            witness_source:
                ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            maximum_bytes: 11,
        }),
        other,
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_eq!(
        ryeos_app::external_content::product_witness_key(&fixture.state, &fixture.witness_hash)
            .unwrap(),
        Some(key),
    );
    assert_eq!(
        resolve(&fixture.state, &fixture.witness_hash),
        Ok(RecordOwner::Owned(witness_owner)),
    );
}

#[tokio::test]
async fn product_services_refuse_unadmitted_operator_contexts() {
    let fixture = fixture(false, 4096, true);
    let mut foreign = fixture.context.clone();
    foreign.fingerprint = format!("fp:{}", "f".repeat(64));
    let mut remote = fixture.context.clone();
    remote.authorized_key_class = Some(AuthorizedKeyPrincipalClass::RemotePrincipal);
    remote.authenticated_origin_site_id = None;
    let mut unverified = fixture.context.clone();
    unverified.verified = false;
    let mut remote_node = fixture.context.clone();
    remote_node.authorized_key_class = Some(AuthorizedKeyPrincipalClass::RemoteNode);
    remote_node.authenticated_origin_site_id = Some(REMOTE_ORIGIN.to_owned());
    let mut malformed = remote.clone();
    malformed.authenticated_origin_site_id = Some(REMOTE_ORIGIN.to_owned());
    malformed.fingerprint = "fp:not-a-hash".to_owned();
    for context in [foreign, remote, unverified, remote_node, malformed] {
        if context.verified && context.fingerprint == fixture.context.fingerprint {
            continue;
        }
        let qualification = external_content_products::qualify(
            ryeos_app::external_content::product_qualification::ProductQualificationRequest {
                witness_hash: fixture.witness_hash.clone(),
                witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                relationship_name: "runtime_to_consumer".to_owned(),
                verifier_chain_root_id: "T-00000000-0000-0000-0000-000000000001".to_owned(),
                verifier_thread_id: "T-00000000-0000-0000-0000-000000000002".to_owned(),
            },
            context.clone(),
            Arc::clone(&fixture.state),
        ).await.unwrap_err();
        // The gate judges the capability; what the service itself still
        // refuses is a context that is not verified and a witness the
        // context's key does not own.
        let qualification_error = format!("{qualification:#}");
        assert!(
            qualification_error.contains("verified")
                || qualification_error.contains("not owned by the key it was loaded for"),
            "{qualification_error}"
        );
        // Compose and import no longer ask who the caller is: the service
        // gate judges the capability at the witness's owner. A call whose
        // context is not verified is still refused by the handler itself.
        if context.verified {
            continue;
        }
        let composition = external_content_products::compose(
            ryeos_app::external_content::product_composition::ComposeRetainedProductsRequest {
                consumer_ref: "config:test/environment".to_owned(),
                project_context: Some(ryeos_app::external_content::product_composition::ProductCompositionProjectContext { snapshot_hash: "a".repeat(64) }),
                selections: vec![ryeos_state::external_content::products::composition::ProductSelection {
                    declaration_id: "runtime".to_owned(),
                    witness_hash: fixture.witness_hash.clone(),
                    witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                    qualification_hash: None,
                    remote_testimony: None,
                }],
                maximum_bytes: 4096,
            },
            context.clone(),
            Arc::clone(&fixture.state),
        )
        .await
        .unwrap_err();
        // Authorization must fail before attempting to resolve this deliberately
        // nonexistent consumer generation or publishing an import stage.
        let composition_error = format!("{composition:#}");
        assert!(
            composition_error.contains("operator")
                || composition_error.contains("verified")
                || composition_error.contains("forwarding proof"),
            "{composition_error}"
        );
        assert!(
            external_content_import::handle(
                ImportRequest::RetainedProduct(RetainedProductImportRequest {
                    witness_hash: fixture.witness_hash.clone(),
                    witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                    maximum_bytes: 11,
                }),
                context,
                Arc::clone(&fixture.state),
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn disabled_acquisition_policy_retains_one_shot_content_launch_coordinates() {
    let fixture = fixture(false, 4096, true);
    let launch_id = format!("L-{}", "b".repeat(32));
    let parameters = json!({
        "launch_id": launch_id,
        "activation_ref": "config:fixture/missing-activation",
        "declaration_id": "runtime"
    });
    let descriptor = product_qualification_launch::CONTENT_DESCRIPTOR;
    let first = ryeos_app::state::test_support::call_service(
        &descriptor,
        parameters.clone(),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await;
    let error = first.expect_err("disabled acquisition policy cannot launch a verifier");
    assert!(
        format!("{error:#}").contains("disabled"),
        "fixture must refuse at the disabled managed-acquisition policy boundary: {error:#}"
    );
    let status = fixture
        .state
        .state_store
        .launch_planning_status(&launch_id, &fixture.context.fingerprint)
        .unwrap()
        .expect("accepted content coordinate must remain owner-queryable");
    assert_eq!(status.status, "failed");
    assert!(status.thread_id.is_none());
    let second = ryeos_app::state::test_support::call_service(
        &descriptor,
        parameters,
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await;
    assert!(
        second.is_err(),
        "refused accepted coordinate must not relaunch"
    );
    assert_eq!(
        fixture
            .state
            .state_store
            .launch_planning_status(&launch_id, &fixture.context.fingerprint,)
            .unwrap()
            .unwrap(),
        status
    );
}

#[tokio::test]
async fn product_launch_scope_cannot_reserve_acquired_content_work() {
    let fixture = fixture(false, 4096, true);
    let mut context = fixture.context.clone();
    context.scopes.retain(|scope| {
        scope != "ryeos.execute.service.external-content/launch-content-qualification"
    });
    let launch_id = format!("L-{}", "c".repeat(32));
    let error = ryeos_app::state::test_support::call_service(
        &product_qualification_launch::CONTENT_DESCRIPTOR,
        json!({
            "launch_id": launch_id,
            "activation_ref": "config:fixture/missing-activation",
            "declaration_id": "runtime"
        }),
        context,
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("missing a required capability"));
    assert!(
        fixture
            .state
            .state_store
            .launch_planning_status(&launch_id, &fixture.context.fingerprint,)
            .unwrap()
            .is_none(),
        "authorization refusal must precede reservation"
    );
}

#[tokio::test]
async fn qualification_launch_reservation_is_one_shot_when_signed_relationship_refuses() {
    let fixture = fixture(false, 4096, true);
    let launch_id = format!("L-{}", "a".repeat(32));
    let request = product_qualification_launch::Request {
        consumer_invocation: None,
        launch_id: launch_id.clone(),
        witness_hash: fixture.witness_hash.clone(),
        witness_source:
            ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
        relationship_name: "missing_qualification_relationship".to_owned(),
        project_context: None,
        auxiliary_product_selections: Vec::new(),
    };
    let first = product_qualification_launch::handle(
        request.clone(),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await;
    assert!(
        first.is_err(),
        "unsigned relationship cannot launch a verifier"
    );
    let status = fixture
        .state
        .state_store
        .launch_planning_status(&launch_id, &fixture.context.fingerprint)
        .unwrap()
        .expect("accepted launch id must remain owner-queryable after refusal");
    assert_eq!(status.status, "failed");
    assert!(status.thread_id.is_none());

    let second = product_qualification_launch::handle(
        request,
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await;
    assert!(
        second.is_err(),
        "repeating an uncertain launch id must not relaunch"
    );
    let repeated = fixture
        .state
        .state_store
        .launch_planning_status(&launch_id, &fixture.context.fingerprint)
        .unwrap()
        .unwrap();
    assert_eq!(repeated, status);
}

#[tokio::test]
async fn admitted_remote_owner_reads_and_stages_own_product_without_ambient_authority() {
    use ryeos_app::external_content::{
        BindConsumerKind, BindRequest, FilesystemImportRequest, ImportShape, ImportStorage,
    };
    let fixture = fixture_with_remote_owner(false, 4096, true, true);
    let remote = fixture.context.clone();
    // This direct-handler fixture starts after authenticated ingress. The
    // node-signed public grant is real; no target operator key is replaced.
    let admitted = ryeos_app::operator_authority::retained_admitted_operator_authority(
        &fixture.state,
        &remote.fingerprint,
        REMOTE_ORIGIN,
    )
    .unwrap();
    assert_eq!(
        admitted.principal_class,
        AuthorizedKeyPrincipalClass::RemotePrincipal
    );
    assert!(
        ryeos_app::operator_authority::retained_admitted_operator_authority(
            &fixture.state,
            &remote.fingerprint,
            "site:wrong-origin"
        )
        .is_err()
    );
    let observed = external_content_products::get(
        read_request(&remote.fingerprint),
        remote.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_eq!(observed["witness_hash"], fixture.witness_hash);
    // A capture needs the producer thread, which is gone; the published
    // witness stays readable.
    let retry =
        external_content_products::capture(request(), remote.clone(), Arc::clone(&fixture.state))
            .await
            .unwrap_err();
    assert!(format!("{retry:#}").contains("product producer root does not exist"));
    let imported = import(&fixture, &fixture.witness_hash, 11).await.unwrap();
    assert_eq!(imported["manifest_hash"], fixture.evidence.manifest_hash);
    {
        let authority = fixture.state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let stage = authority
            .require_recovery()
            .unwrap()
            .open_durable_cas_upload_admitted(
                &guard,
                imported["staging_id"].as_str().unwrap(),
                remote.fingerprint.strip_prefix("fp:").unwrap(),
            )
            .unwrap();
        stage
            .ensure_protects_object(&fixture.evidence.manifest_hash)
            .unwrap();
        assert!(stage.admitted_target_hash().is_none());
    }
    let local = ryeos_node_runtime::operator_identity::test_support::load_operator(
        &fixture.state.config.app_root,
    )
    .unwrap();
    let foreign = HandlerContext::new_with_authority(
        local.principal_id(),
        remote.scopes.clone(),
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    // The handler holds no caller check: the gate judges whose product this
    // is (another identity's scope-own caller is turned away there, proved
    // through the route in `authority_family_real_product_witness`). A caller
    // the gate admitted, which is all that reaches this call, gets a stage of
    // its own, and the witness stays the remote owner's.
    let foreign_key = ryeos_app::external_content::acting_key(&foreign).unwrap();
    let foreign_import = external_content_import::handle(
        ImportRequest::RetainedProduct(RetainedProductImportRequest {
            witness_hash: fixture.witness_hash.clone(),
            witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            maximum_bytes: 11,
        }),
        foreign,
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_ne!(foreign_import["staging_id"], imported["staging_id"]);
    assert_eq!(
        fixture
            .state
            .state_store
            .pinned_state_authority()
            .unwrap()
            .require_recovery()
            .unwrap()
            .durable_cas_upload_owner(foreign_import["staging_id"].as_str().unwrap())
            .unwrap(),
        Some(foreign_key),
        "the new stage belongs to the caller"
    );
    assert_eq!(
        ryeos_app::external_content::product_witness_key(&fixture.state, &fixture.witness_hash)
            .unwrap(),
        Some(remote.fingerprint.clone()),
    );
    let ambient = external_content_import::handle(
        ImportRequest::Filesystem(FilesystemImportRequest {
            root: "not-admitted".into(),
            path: "runtime".into(),
            shape: ImportShape::Tree,
            storage: ImportStorage::Content,
            maximum_bytes: 11,
            expected_file_sha256: None,
            hold: None,
        }),
        remote.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap_err();
    // The handler holds no caller check: the service gate judges the
    // capability, so a call that reaches the handler is stopped by the node's
    // own policy, which admits no such root.
    assert!(format!("{ambient:#}").contains("root is not admitted"));
    let general_bind = ryeos_app::external_content::bind(
        Arc::clone(&fixture.state),
        remote,
        BindRequest {
            staging_id: imported["staging_id"].as_str().unwrap().into(),
            request_digest: imported["request_digest"].as_str().unwrap().into(),
            manifest_hash: fixture.evidence.manifest_hash.clone(),
            consumer_ref: Some("config:test/not-admitted".into()),
            consumer_kind: BindConsumerKind::InstalledBundle,
            project_identity: None,
            project_snapshot_hash: None,
            project_path: None,
            product_selections: None,
            product_owner_principal: None,
        },
    )
    .await
    .unwrap_err();
    // The bind holds no caller check either: the consumer the node does not
    // admit stops it, whoever calls. The refusal is the engine's, from
    // resolving the consumer item, not an authority refusal.
    assert!(
        general_bind
            .downcast_ref::<ryeos_engine::error::EngineError>()
            .is_some(),
        "the node's own consumer resolution stops the bind: {general_bind:#}"
    );
    assert!(
        !format!("{general_bind:#}").contains("local_client"),
        "{general_bind:#}"
    );
}

#[test]
fn remote_owned_product_binding_requires_unchanged_current_grant() {
    use ryeos_state::objects::{ExternalContentBinding, ExternalContentConsumerAuthority};
    let fixture = fixture_with_remote_owner(false, 4096, true, true);
    let operator =
        NodeIdentity::load(&fixture._directory.path().join("source-operator.pem")).unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        operator.fingerprint(),
        &fixture.state.config.authorized_keys_dir,
        &fixture.state.identity,
    )
    .unwrap()
    .unwrap();
    let product_authority = ryeos_app::owned_operation::owner_authority(
        &fixture.state,
        &operator.principal_id(),
        ryeos_app::owned_operation::OwnedOperation::ProductOwner,
    )
    .unwrap();
    assert_eq!(product_authority.owner_principal, operator.principal_id());
    assert_eq!(product_authority.origin_site_id, REMOTE_ORIGIN);
    assert_eq!(
        product_authority.principal_class,
        AuthorizedKeyPrincipalClass::RemotePrincipal
    );
    assert_eq!(product_authority.grant_digest, grant.source_file_hash);
    let consumer = ExternalContentConsumerAuthority::installed_bundle(
        "config:test/product-consumer".into(),
        "a".repeat(64),
    )
    .unwrap();
    let binding = ExternalContentBinding::active(
        fixture.evidence.manifest_hash.clone(),
        fixture.evidence.manifest_kind.clone(),
        consumer.clone(),
        fixture.state.identity.fingerprint().into(),
        operator.fingerprint().into(),
        "ryeos.execute.service.external-content/import-retained-product".to_owned(),
    )
    .unwrap();
    let authority = fixture.state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let binding_hash = cas.store_object(&binding.to_value().unwrap()).unwrap();
    let signer = NodeIdentitySigner::from_identity(&fixture.state.identity);
    fixture
        .state
        .state_store
        .with_state_db(|db| {
            db.ensure_current_external_content_binding_epoch(&guard)?;
            db.advance_generic_head_ref(
                ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                &binding.binding_subject_id,
                &binding_hash,
                None,
                &signer,
                &guard,
            )
        })
        .unwrap();
    drop(guard);
    let read = || {
        ryeos_app::external_content::require_active_binding(
            &fixture.state,
            &cas,
            &fixture.evidence.manifest_hash,
            &consumer,
        )
    };
    read().unwrap();
    let (grant_path, _, _) = ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &fixture.state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "narrowed remote operator",
            &["ryeos.execute.service.external-content/product".into()],
        ),
        "2026-09-10T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &fixture.state.identity,
        WildcardPolicy::Reject,
        false,
        Some(REMOTE_ORIGIN),
        false,
    )
    .unwrap();
    assert!(
        read().is_err(),
        "changed grant cannot authorize its previous binding"
    );
    std::fs::remove_file(grant_path).unwrap();
    assert!(
        ryeos_app::owned_operation::owner_authority(
            &fixture.state,
            &operator.principal_id(),
            ryeos_app::owned_operation::OwnedOperation::ProductOwner,
        )
        .is_err(),
        "revoked remote product owner cannot prepare a selected consumer"
    );
    assert!(
        read().is_err(),
        "revoked grant cannot authorize retained binding bytes"
    );
}

#[test]
fn selected_launch_is_target_local_without_erasing_remote_principal_origin() {
    use ryeos_app::external_content::product_composition::admit_root_product_selections;
    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace, SubjectResolutionAuthority};
    use ryeos_engine::resolution::{
        KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor, TrustClass,
    };
    use ryeos_state::external_content::products::composition::{
        ProductSelection, ProductSelectionInput, ProductSelectionTarget,
    };

    let fixture = fixture_with_remote_owner(false, 4096, true, true);
    let context = ryeos_app::operator_authority::retained_admitted_operator_authority(
        &fixture.state,
        &fixture.context.fingerprint,
        REMOTE_ORIGIN,
    )
    .unwrap()
    .handler_context();
    assert_ne!(REMOTE_ORIGIN, fixture.state.threads.site_id());
    // No consumer is mocked as admitted: this deliberately untrusted unresolved
    // item proves the serving-site fence runs before source/witness admission.
    // Full selected-program success remains the installed producer qualification.
    let mut resolution = ResolutionOutput {
        root: ResolvedAncestor {
            requested_id: "tool:test/not-admitted".into(),
            resolved_ref: "tool:test/not-admitted".into(),
            source_path: "/diagnostic/not-admitted.yaml".into(),
            source_space: ItemSpace::Project,
            source_root: ItemSourceRoot::Project,
            trust_class: TrustClass::UntrustedProject,
            signer_fingerprint: None,
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: "fixture".into(),
            source_content_digest: "a".repeat(64),
            raw_content_digest: "b".repeat(64),
        },
        ancestors: Vec::new(),
        references_edges: Vec::new(),
        referenced_items: Vec::new(),
        step_outputs: Default::default(),
        effective_trust_class: TrustClass::UntrustedProject,
        composed: KindComposedView {
            composed: json!({}),
            derived: Default::default(),
            policy_facts: Default::default(),
        },
    };
    let roots = fixture.state.engine.resolution_roots(
        None,
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
    );
    let subject = SubjectResolutionAuthority::PinnedGeneration {
        snapshot_hash: "d".repeat(64),
    };
    let selection = ProductSelection {
        declaration_id: "runtime".into(),
        witness_hash: fixture.witness_hash.clone(),
        witness_source:
            ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
        qualification_hash: None,
        remote_testimony: None,
    };
    for target in [
        ProductSelectionTarget::Root {},
        ProductSelectionTarget::ContentDependency {
            binding: "environment".into(),
        },
    ] {
        let inputs = vec![ProductSelectionInput {
            target: target.clone(),
            selection: selection.clone(),
        }];
        for recovered in [false, true] {
            let error = admit_root_product_selections(
                &fixture.state,
                REMOTE_ORIGIN,
                &fixture.state.engine,
                &roots,
                &subject,
                &mut resolution,
                Some(&context.fingerprint),
                Some(&context),
                &inputs,
                None,
                recovered,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("current site differs from the serving node"),
                "{target:?}, recovered={recovered}: {error:#}"
            );
            assert!(resolution.composed.derived.is_empty());
            if matches!(target, ProductSelectionTarget::ContentDependency { .. }) {
                // At the correct serving site this batch is left for the
                // separate content-dependency owner, not rejected for origin.
                admit_root_product_selections(
                    &fixture.state,
                    fixture.state.threads.site_id(),
                    &fixture.state.engine,
                    &roots,
                    &subject,
                    &mut resolution,
                    Some(&context.fingerprint),
                    Some(&context),
                    &inputs,
                    None,
                    recovered,
                )
                .unwrap();
                assert!(resolution.composed.derived.is_empty());
            }
        }
    }
    let different_owner = format!("fp:{}", "f".repeat(64));
    let error = admit_root_product_selections(
        &fixture.state,
        fixture.state.threads.site_id(),
        &fixture.state.engine,
        &roots,
        &subject,
        &mut resolution,
        Some(&different_owner),
        Some(&context),
        &vec![ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection,
        }],
        None,
        false,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("ingress differs from its admitted owner")
    );
}

#[tokio::test]
async fn exact_import_refuses_unpublished_wrong_owner_and_wrong_node_witnesses() {
    let fixture = fixture(false, 4096, false);
    let observed = external_content_products::get(
        read_request(&fixture.context.fingerprint),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_eq!(observed["state"], "missing");
    let missing_producer = external_content_products::capture(
        request(),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap_err();
    assert!(format!("{missing_producer:#}").contains("product producer root does not exist"));
    let unpublished = import(&fixture, &fixture.witness_hash, 11)
        .await
        .unwrap_err();
    assert!(format!("{unpublished:#}").contains("not currently published"));

    let (wrong_owner_hash, wrong_node_hash) = {
        let authority = fixture.state.state_store.pinned_state_authority().unwrap();
        let _guard = authority.acquire_shared_guard().unwrap();
        let cas = authority.cas_store().unwrap();
        let mut wrong_owner = fixture.evidence.clone();
        wrong_owner.owner_principal = format!("fp:{}", "f".repeat(64));
        let signer = NodeIdentitySigner::from_identity(&fixture.state.identity);
        let wrong_owner = wrong_owner
            .sign_attestation(&signer, "2026-09-07T00:00:00Z".to_owned())
            .unwrap();
        let other_node =
            NodeIdentity::create(&fixture._directory.path().join("other-node.pem")).unwrap();
        let foreign_signer = NodeIdentitySigner::from_identity(&other_node);
        let wrong_node = fixture
            .evidence
            .sign_attestation(&foreign_signer, "2026-09-07T00:00:00Z".to_owned())
            .unwrap();
        (
            cas.store_object(&wrong_owner.to_value()).unwrap(),
            cas.store_object(&wrong_node.to_value()).unwrap(),
        )
    };
    // The witness names another owner, but its coordinate is not that
    // owner's current publication, so the import refuses it.
    assert!(import(&fixture, &wrong_owner_hash, 11).await.is_err());
    // The gate and the loader read the owner from the same place: the
    // witness's own signed attestation, never the request.
    let key_of = |hash: &str| {
        ryeos_app::external_content::product_witness_key(&fixture.state, hash).unwrap()
    };
    assert_eq!(
        key_of(&wrong_owner_hash),
        Some(format!("fp:{}", "f".repeat(64)))
    );
    assert_eq!(key_of(&"e".repeat(64)), None);
    let wrong_node = import(&fixture, &wrong_node_hash, 11).await.unwrap_err();
    // A witness another node signed names that node as its issuer: the
    // import refuses it there, before its signature is read.
    assert!(
        format!("{wrong_node:#}").contains("issuer fingerprint mismatch"),
        "{wrong_node:#}"
    );
}

#[tokio::test]
async fn malformed_subjects_fail_verification_and_cannot_acquire_import_authority() {
    for large_tier in [false, true] {
        let fixture = fixture(large_tier, 4096, false);
        let lying_witness = {
            let authority = fixture.state.state_store.pinned_state_authority().unwrap();
            let _guard = authority.acquire_shared_guard().unwrap();
            let cas = authority.cas_store().unwrap();
            let mut manifest = cas
                .get_object(&fixture.evidence.manifest_hash)
                .unwrap()
                .unwrap();
            // Internally consistent manifest accounting must not replace
            // verification of the retained blob's actual bytes.
            manifest["entries"][0]["size"] = json!(12);
            manifest["total_bytes"] = json!(12);
            let mut evidence = fixture.evidence.clone();
            evidence.manifest_hash = cas.store_object(&manifest).unwrap();
            evidence.total_bytes = 12;
            let signer = NodeIdentitySigner::from_identity(&fixture.state.identity);
            let attestation = evidence
                .sign_attestation(&signer, "2026-09-07T00:00:00Z".to_owned())
                .unwrap();
            cas.store_object(&attestation.to_value()).unwrap()
        };
        {
            let authority = fixture.state.state_store.pinned_state_authority().unwrap();
            let guard = authority.acquire_shared_guard().unwrap();
            let error = ryeos_state::external_content::products::publication::lookup_product_witness_hash_guarded(
                &authority,
                &ProductCaptureCoordinate::from_evidence(&fixture.evidence).unwrap(),
                &lying_witness,
                fixture.state.identity.verifying_key(),
                fixture.state.node_policy.require::<NodeObjectClosurePolicy>().unwrap().closure_limits().unwrap(),
                &guard,
            ).unwrap_err();
            assert!(format!("{error:#}").contains("size"), "{error:#}");
        }
        // Import requires current publication before scrubbing the payload.
        // An unattached attestation cannot bypass that gate, even when signed
        // by this node. The shared verifier above proves the size refusal.
        let error = import(&fixture, &lying_witness, 12).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("not currently published"),
            "{error:#}"
        );
    }
}

#[tokio::test]
async fn published_retry_survives_abandoned_upload_retirement() {
    let fixture = fixture(false, 4096, true);
    let staging_id = {
        let authority = fixture.state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &fixture.state.config.app_root,
        )
        .unwrap();
        let mut stage = authority
            .require_recovery()
            .unwrap()
            .begin_durable_cas_upload_admitted(
                &guard,
                operator.fingerprint(),
                "external-content-import",
                &ryeos_state::DurableCasPublicationKey::external_content_import(&"e".repeat(64))
                    .unwrap(),
                None,
            )
            .unwrap();
        stage
            .protect_cas_closure(
                &guard,
                [fixture.evidence.manifest_hash.as_str()],
                std::iter::empty(),
            )
            .unwrap();
        // Equivalent durable state to interruption after product head publication
        // but before capture's old import stage was settled. The witness is the
        // authoritative answer; this unacknowledged stage is cleanup work only.
        stage.staging_id().to_owned()
    };
    let retry = external_content_products::get(
        read_request(&fixture.context.fingerprint),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_eq!(retry["witness_hash"], fixture.witness_hash);
    assert_eq!(retry["idempotent"], true);
    {
        let authority = fixture.state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_exclusive_guard(true).unwrap();
        let recovery = authority.require_recovery().unwrap();
        // An explicit test maintenance cutoff, not a built-in product TTL.
        assert_eq!(
            recovery
                .retire_durable_cas_uploads_created_before("2099-01-01T00:00:00Z", &guard)
                .unwrap(),
            1,
        );
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &fixture.state.config.app_root,
        )
        .unwrap();
        assert!(
            recovery
                .open_durable_cas_upload_admitted(&guard, &staging_id, operator.fingerprint())
                .is_err()
        );
    }
    let observed = external_content_products::get(
        read_request(&fixture.context.fingerprint),
        fixture.context.clone(),
        Arc::clone(&fixture.state),
    )
    .await
    .unwrap();
    assert_eq!(observed["witness_hash"], fixture.witness_hash);
    assert_eq!(
        import(&fixture, &fixture.witness_hash, 11).await.unwrap()["manifest_hash"],
        fixture.evidence.manifest_hash,
    );
}

/// Publish the generic origin admission of `witness_hash` signed by this
/// node, standing in for an admission imported from the origin.
fn origin_admission(fixture: &Fixture) -> String {
    let state = &fixture.state;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()
        .unwrap()
        .closure_limits()
        .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let signer = NodeIdentitySigner::from_identity(&state.identity);
    let mut request = ryeos_state::AdmissionRequest::accepted(
        fixture.witness_hash.clone(),
        ryeos_state::admission::LOCAL_ADMISSION_POLICY,
    );
    request.limits = limits;
    state
        .state_store
        .with_state_db(|db| {
            ryeos_state::admit_root(
                db,
                &request,
                &signer,
                state.identity.verifying_key(),
                &guard,
            )
        })
        .unwrap()
        .attestation_hash
}

fn accept_for(
    fixture: &Fixture,
    owner: &str,
    admission_hash: &str,
) -> anyhow::Result<(
    ryeos_state::AdmissionResult,
    ryeos_state::external_content::products::publication::VerifiedProductWitness,
)> {
    ryeos_app::external_content::product_receipt::accept_product_for_owner(
        &fixture.state,
        owner,
        admission_hash,
        &fixture.witness_hash,
        fixture.state.identity.verifying_key(),
        4096,
    )
}

#[test]
fn acceptance_core_accepts_for_an_explicit_remote_owner_and_is_idempotent() {
    let fixture = fixture_with_remote_owner(false, 4096, true, true);
    let local_operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
        &fixture.state.config.app_root,
    )
    .unwrap();
    assert_ne!(fixture.context.fingerprint, local_operator.principal_id());
    let admission = origin_admission(&fixture);
    let (first, witness) = accept_for(&fixture, &fixture.context.fingerprint, &admission).unwrap();
    assert!(!first.reused_existing);
    assert_eq!(witness.attestation_hash, fixture.witness_hash);
    assert_eq!(
        witness.evidence.owner_principal,
        fixture.context.fingerprint
    );
    let (second, _) = accept_for(&fixture, &fixture.context.fingerprint, &admission).unwrap();
    assert!(second.reused_existing);
    assert_eq!(second.attestation_hash, first.attestation_hash);
}

#[test]
fn acceptance_core_refuses_a_principal_that_does_not_own_the_witness() {
    let fixture = fixture_with_remote_owner(false, 4096, true, true);
    let admission = origin_admission(&fixture);
    let stranger = format!("fp:{}", "f".repeat(64));
    let error = accept_for(&fixture, &stranger, &admission).unwrap_err();
    assert!(
        format!("{error:#}").contains("same configured operator"),
        "{error:#}"
    );
}

#[test]
fn a_remote_owner_that_is_no_operator_signer_owns_by_its_live_grant() {
    let fixture =
        build_fixture_with_remote_owner(false, 4096, true, true, LargeObjectState::None, false);
    let owner = ryeos_app::owned_operation::owner_authority(
        &fixture.state,
        &fixture.context.fingerprint,
        ryeos_app::owned_operation::OwnedOperation::ProductOwner,
    )
    .unwrap();
    assert_eq!(owner.owner_principal, fixture.context.fingerprint);
    assert_eq!(owner.origin_site_id, REMOTE_ORIGIN);
    // The same key, for a kind whose capability its grant does not hold.
    let error = ryeos_app::owned_operation::owner_authority(
        &fixture.state,
        &fixture.context.fingerprint,
        ryeos_app::owned_operation::OwnedOperation::ManagedActivation,
    )
    .unwrap_err();
    let Some(ryeos_app::handler_error::HandlerError::Structured { status, .. }) =
        error.downcast_ref::<ryeos_app::handler_error::HandlerError>()
    else {
        panic!("a typed refusal: {error:#}");
    };
    assert_eq!(*status, 403, "{error:#}");
    assert!(
        !format!("{error:#}").contains("operator_key_required"),
        "{error:#}"
    );
}

#[test]
fn acceptance_core_accepts_a_large_content_product_whose_object_is_resident() {
    let fixture = build_fixture(true, 4096, true, true, LargeObjectState::Resident);
    let admission = origin_admission(&fixture);
    let (accepted, witness) =
        accept_for(&fixture, &fixture.context.fingerprint, &admission).unwrap();
    assert!(!accepted.reused_existing);
    assert_eq!(witness.attestation_hash, fixture.witness_hash);
}

#[test]
fn acceptance_core_refuses_a_large_content_product_without_its_object_or_sidecar_match() {
    for (state, expected) in [
        (LargeObjectState::Absent, "is absent"),
        (
            LargeObjectState::SidecarMismatch,
            "contradicts its admitted manifest",
        ),
    ] {
        let fixture = build_fixture(true, 4096, false, true, state);
        let admission = origin_admission(&fixture);
        let error = accept_for(&fixture, &fixture.context.fingerprint, &admission).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}
