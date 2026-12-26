//! A second holder of `node.bundle.replace` runs a stopped-node bundle-set
//! update to its end, on top of a selection the init key signed. The
//! set is one the test publisher signed into the node's CAS and the update is
//! the node's own code, run in this process with its judgement, selection,
//! apply and completion; only the remote read and the release evidence are
//! replaced, as in the chain test. The new completion names the second holder,
//! the selection it signed is accepted by the publication policy, and the real
//! daemon boots on it.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use ryeos_app::bundle_publication::ReleasePolicyBinding;
use ryeos_app::bundle_publication::consumer::ResolvedSetCoordinate;
use ryeos_app::bundle_publication::test_publication::{
    BundleTarget, SetSpec, TestPublisher, publish_set,
};
use ryeos_node::bundle_set_update::{
    BundleSetUpdateSelection, StoppedBundleSetUpdateOperation, StoppedBundleSetUpdateRequest,
};

const NAMESPACE: &str = "official";

fn publisher() -> TestPublisher {
    TestPublisher::from_seed(0x71)
}

fn binding() -> ReleasePolicyBinding {
    ReleasePolicyBinding {
        catalog_namespace: NAMESPACE.to_owned(),
        bundle_publication_policy_section_digest: "8".repeat(64),
        trust_epoch: 1,
    }
}

/// Publish a set that adds `extra` at `version`, then run the stopped update
/// to it as the key at `key_path`.
async fn update(
    app_root: &Path,
    scratch: &Path,
    fixture: &common::fast_fixture::FastFixture,
    version: &str,
    sequence: u64,
    previous: Option<String>,
    key_path: std::path::PathBuf,
) -> ResolvedSetCoordinate {
    let tree = scratch.join(format!("extra-{version}"));
    std::fs::create_dir_all(tree.join(".ryeos")).expect("tree dir");
    let manifest = format!(
        "name: extra\nversion: {version}\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
    );
    std::fs::write(
        tree.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            &manifest,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )
    .expect("write the signed manifest");
    let cas = ryeos_node::bundle_set_update::open_stopped_bundle_cas(app_root).expect("the CAS");
    let substrate = ryeos_node::load_verified_substrate_identity(app_root).expect("substrate");
    let core = app_root.join(ryeos_engine::AI_DIR).join("bundles/core");
    let published = publish_set(
        &cas,
        &SetSpec {
            publisher: &publisher(),
            binding: binding(),
            set_name: "development",
            target: BundleTarget::Portable,
            substrate_protocol: substrate.protocol,
            substrate_image_digest: &substrate.image_digest,
            sequence,
            previous_publication_attestation_hash: previous,
            bundles: vec![("core", core.as_path()), ("extra", tree.as_path())],
        },
    )
    .expect("sign the set");
    drop(cas);
    let c = published.coordinate;
    let request = StoppedBundleSetUpdateRequest {
        schema: "ryeos.bundle-set-update-request.v1".into(),
        operation: StoppedBundleSetUpdateOperation::StoppedExactSetUpdate,
        catalog_remote: "release".into(),
        catalog_namespace: NAMESPACE.into(),
        selection: BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash: c.catalog_publication_attestation_hash.clone(),
            catalog_publication_hash: c.catalog_publication_hash.clone(),
            catalog_snapshot_hash: c.catalog_snapshot_hash.clone(),
            set_attestation_hash: c.set_attestation_hash.clone(),
            set_hash: c.set_hash.clone(),
        },
        operator_signing_key: key_path,
        allow_catalog_rollback: false,
    };
    ryeos_api::remote::test_publication::update_stopped_under_test_publisher(
        app_root,
        request,
        &publisher(),
        binding(),
        c.clone(),
    )
    .await
    .expect("the update runs to its end");
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_holder_of_the_replace_grant_runs_an_update_to_its_end_and_the_node_boots() {
    // The second holder: a key the node was not initialized with, granted the
    // replace scope and nothing else.
    let second_dir = tempfile::tempdir().expect("temporary second holder");
    let key_path = second_dir.path().join("second-key.pem");
    let second = ryeos_node_runtime::identity::NodeIdentity::create(&key_path)
        .expect("create the second holder's key");
    let second_fingerprint =
        ryeos_engine::trust::compute_fingerprint(&second.signing_key().public_key());
    let (mut b, fixture) = DaemonHarness::start_fast_core_only_with(|state_path, _, _| {
        common::fast_fixture::log_genesis_for_operator(state_path)
    })
    .await
    .expect("start the node");
    b.stop_gracefully().await.expect("stop to update");
    let app_root = b.state_path.clone();
    let initial = ryeos_node::init::verify_init_completion(&app_root)
        .expect("the completion verifies")
        .expect("a completion exists");
    assert_ne!(second_fingerprint, initial.operator_fingerprint);
    let scope = ryeos_node::offline_operation::table::lookup("node.bundle.replace")
        .expect("the replace operation")
        .scope();
    common::fast_fixture::write_authorized_key_with_scopes(
        &app_root,
        second.signing_key(),
        &fixture.node,
        &[scope.as_str()],
    )
    .expect("grant the second key the replace scope");
    // The grant is issued by the grant act, so the authority log holds it: the
    // update the second holder signs names where the log records their grant.
    common::fast_fixture::log_grant_as_it_stands(&app_root, second.signing_key(), &fixture.node)
        .expect("log the second key's grant through the grant act");
    // The grant says what the key may do; the signer registry says whose
    // signatures the node trusts. A key that signs the node's documents needs
    // both.
    common::fast_fixture::record_operator_signer(&app_root, second.signing_key(), &fixture.node)
        .expect("record the second key as a signer");

    // Two updates on one node: the init key's, then the second holder's, each
    // on a set the test publisher signed into the CAS adding one bundle.
    let scratch = tempfile::tempdir().expect("scratch");
    let init_key_path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).operator_signing_key_path();
    let first = update(
        &app_root,
        scratch.path(),
        &fixture,
        "1.0.0",
        0,
        None,
        init_key_path,
    )
    .await;
    let by_init = ryeos_node::init::verify_init_completion(&app_root)
        .expect("the first update's completion verifies")
        .expect("a completion exists");
    assert_eq!(by_init.operator_fingerprint, initial.operator_fingerprint);
    // The selection now on the node is signed by the init key; the second
    // holder's update goes on top of it.
    let after_second = update(
        &app_root,
        scratch.path(),
        &fixture,
        "1.1.0",
        1,
        Some(first.catalog_publication_attestation_hash.clone()),
        key_path,
    )
    .await;
    assert_ne!(after_second.set_hash, first.set_hash);

    // The new completion names the second holder, and verifies.
    let after = ryeos_node::init::verify_init_completion(&app_root)
        .expect("the new completion verifies")
        .expect("a completion exists");
    assert_eq!(after.operator_fingerprint, second_fingerprint);
    assert_ne!(after.completion_digest, by_init.completion_digest);
    assert!(
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/bundles/extra.yaml")
            .is_file(),
        "the update's bundle is registered"
    );

    b.respawn_with(|_| {})
        .await
        .expect("the node boots on the second holder's completion");
    assert_eq!(
        ryeos_node::init::verify_init_completion(&app_root)
            .expect("the completion still verifies")
            .expect("a completion exists")
            .operator_fingerprint,
        second_fingerprint
    );
}
