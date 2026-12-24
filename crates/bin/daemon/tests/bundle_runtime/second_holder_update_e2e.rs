//! A second holder of `node.bundle.replace` runs a stopped-node bundle-set
//! update to its end: the key the node was initialized with takes no part. The
//! set is one the test publisher signed into the node's CAS and the update is
//! the node's own code, run in this process with its judgement, selection,
//! apply and completion; only the remote read and the release evidence are
//! replaced, as in the chain test. The new completion names the second holder,
//! the selection it signed is accepted by the publication policy, and the real
//! daemon boots on it.

use ryeosd::test_support as common;

use common::DaemonHarness;
use ryeos_app::bundle_publication::ReleasePolicyBinding;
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

#[tokio::test(flavor = "multi_thread")]
async fn a_second_holder_of_the_replace_grant_runs_an_update_to_its_end_and_the_node_boots() {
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

    // The second holder: a key the node was not initialized with, granted the
    // replace scope and nothing else.
    let second_dir = tempfile::tempdir().expect("temporary second holder");
    let key_path = second_dir.path().join("second-key.pem");
    let second = ryeos_node_runtime::identity::NodeIdentity::create(&key_path)
        .expect("create the second holder's key");
    let second_fingerprint =
        ryeos_engine::trust::compute_fingerprint(&second.signing_key().public_key());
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

    // A set that adds one bundle, signed by the test publisher into the CAS.
    let scratch = tempfile::tempdir().expect("scratch");
    let tree = scratch.path().join("extra");
    std::fs::create_dir_all(tree.join(".ryeos")).expect("tree dir");
    std::fs::write(
        tree.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            "name: extra\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n",
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )
    .expect("write the signed manifest");
    let cas = ryeos_node::bundle_set_update::open_stopped_bundle_cas(&app_root).expect("the CAS");
    let substrate = ryeos_node::load_verified_substrate_identity(&app_root).expect("substrate");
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
            sequence: 0,
            previous_publication_attestation_hash: None,
            bundles: vec![("core", core.as_path()), ("extra", tree.as_path())],
        },
    )
    .expect("sign the set");
    drop(cas);

    let c = &published.coordinate;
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
        &app_root,
        request,
        &publisher(),
        binding(),
        c.clone(),
    )
    .await
    .expect("the second holder's update runs to its end");

    // The new completion names the second holder, and verifies.
    let after = ryeos_node::init::verify_init_completion(&app_root)
        .expect("the new completion verifies")
        .expect("a completion exists");
    assert_eq!(after.operator_fingerprint, second_fingerprint);
    assert_ne!(after.completion_digest, initial.completion_digest);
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
