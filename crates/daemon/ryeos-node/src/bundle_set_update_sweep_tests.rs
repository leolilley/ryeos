//! A set fetched for a signed update request stays whole through a CAS sweep
//! while its stage record stands, and the update still verifies from it. The
//! control is the same store with no stage record: the sweep collects the set.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ryeos_app::bundle_publication::consumer;
use ryeos_app::bundle_publication::test_publication::{
    AcceptingProof, BundleTarget, PublishedSet, SetSpec, TestPublisher, TestPublisherPolicy,
    publish_set,
};
use ryeos_app::bundle_publication::{ReleasePolicyBinding, tree};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_state::gc::{AdditionalCasRoots, GcParams, run_gc_with_additional_roots};

use super::{self as bundle_set_update_stage, BundleSetUpdateStage, STAGE_SCHEMA};

fn binding() -> ReleasePolicyBinding {
    ReleasePolicyBinding {
        catalog_namespace: "official".into(),
        bundle_publication_policy_section_digest: "8".repeat(64),
        trust_epoch: 1,
    }
}

fn tree_of(root: &Path, name: &str) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join(".ryeos")).unwrap();
    let file = dir.join(".ryeos/item.txt");
    std::fs::write(&file, name).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    for path in [dir.clone(), dir.join(".ryeos")] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    dir
}

struct Store {
    _dir: tempfile::TempDir,
    app_root: PathBuf,
    cas: lillux::CasStore,
    node: NodeIdentity,
    published: PublishedSet,
    publisher: TestPublisher,
}

fn store() -> Store {
    // The daemon installs the application's object contracts at start; the
    // sweep cannot follow a set's objects without them.
    ryeos_app::object_contracts::install().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let app_root = std::fs::canonicalize(dir.path()).unwrap().join("node");
    let state = ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).state();
    std::fs::create_dir_all(state.join("objects")).unwrap();
    std::fs::create_dir_all(state.join("refs")).unwrap();
    let cas = lillux::CasStore::new(state.join("objects"));
    std::fs::create_dir_all(app_root.join("keys")).unwrap();
    let node = NodeIdentity::create(&app_root.join("keys/node.pem")).unwrap();
    let publisher = TestPublisher::from_seed(3);
    let published = publish_set(
        &cas,
        &SetSpec {
            publisher: &publisher,
            binding: binding(),
            set_name: "development",
            target: BundleTarget::Portable,
            substrate_protocol: 1,
            substrate_image_digest: &format!("sha256:{}", "9".repeat(64)),
            sequence: 0,
            previous_publication_attestation_hash: None,
            bundles: vec![
                ("core", tree_of(dir.path(), "core").as_path()),
                ("extra", tree_of(dir.path(), "extra").as_path()),
            ],
        },
    )
    .unwrap();
    Store {
        _dir: dir,
        app_root,
        cas,
        node,
        published,
        publisher,
    }
}

fn stage_record(store: &Store) -> BundleSetUpdateStage {
    let c = &store.published.coordinate;
    BundleSetUpdateStage {
        schema: STAGE_SCHEMA.to_owned(),
        request_digest: "a".repeat(64),
        catalog_remote: "release".into(),
        catalog_namespace: "official".into(),
        catalog_publication_attestation_hash: c.catalog_publication_attestation_hash.clone(),
        catalog_publication_hash: c.catalog_publication_hash.clone(),
        catalog_snapshot_hash: c.catalog_snapshot_hash.clone(),
        set_attestation_hash: c.set_attestation_hash.clone(),
        set_hash: c.set_hash.clone(),
        catalog_publication_sequence: 0,
        expected_bundle_set: "e".repeat(64),
        allow_catalog_rollback: false,
        staged_at: "2026-12-24T00:00:00Z".into(),
    }
}

/// The roots the node's maintenance sweep takes from its stage records, then
/// one real sweep with them.
fn sweep(store: &Store) -> ryeos_state::gc::GcResult {
    let roots = bundle_set_update_stage::object_roots(
        &store.app_root,
        &store.node.signing_key().public_key(),
    )
    .unwrap();
    run_gc_with_additional_roots(
        &ryeos_engine::roots::RuntimeRoot::new(store.app_root.clone()).state(),
        &ryeos_state::refs::TrustStore::new(),
        None,
        &GcParams::default(),
        &AdditionalCasRoots {
            object_hashes: roots,
            blob_hashes: Vec::new(),
        },
    )
    .unwrap()
}

fn verifies(store: &Store) -> anyhow::Result<()> {
    let policy = TestPublisherPolicy::trusting(&store.publisher);
    let verified = consumer::verify_curated_set(
        &store.published.coordinate.set_attestation_hash,
        &store.cas,
        &policy,
        &AcceptingProof,
        &AcceptingProof,
        &binding(),
    )?;
    // The apply also reads every bundle's tree back out of the store.
    let scratch = tempfile::tempdir()?;
    for (name, generation) in verified.generations() {
        let manifest: ryeos_state::objects::ExternalContentManifestObject = serde_json::from_value(
            store
                .cas
                .get_object(&generation.generation().content_manifest_hash)?
                .ok_or_else(|| anyhow::anyhow!("manifest of {name} is gone"))?,
        )?;
        tree::materialize_bundle_tree(&manifest, &store.cas, &scratch.path().join(name))?;
    }
    Ok(())
}

#[test]
fn a_staged_set_survives_a_sweep_whole_and_still_verifies_and_materializes() {
    let store = store();
    verifies(&store).unwrap();
    bundle_set_update_stage::write(
        &store.app_root,
        store.node.signing_key(),
        &stage_record(&store),
    )
    .unwrap();
    let swept = sweep(&store);
    assert_eq!(swept.deleted_objects, 0, "the stage roots the whole set");
    verifies(&store).expect("the set verifies and its trees materialize after the sweep");
}

#[test]
fn the_control_without_a_stage_record_loses_the_set() {
    let store = store();
    let swept = sweep(&store);
    assert!(
        swept.deleted_objects > 0,
        "the same store with no stage record is swept"
    );
    assert!(
        verifies(&store).is_err(),
        "an unstaged set no longer verifies"
    );
}
