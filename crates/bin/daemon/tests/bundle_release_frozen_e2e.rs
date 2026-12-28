//! End to end: a frozen catalog namespace refuses the bundle-release services
//! that read it under one typed code, before any work on the request.
//!
//! The node starts on the release-authority composition and names its own key
//! as the publisher of the `official` namespace, frozen or not. The requests
//! name a source snapshot no project holds: a frozen namespace refuses them
//! with `catalog_namespace_frozen` (409), and a namespace that is not frozen
//! goes on to the work, so it answers with some other refusal.

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::bundle_release_fixture::plant_release_catalog_frozen;
use common::catalog_policy_fixture::{CatalogAuthority, catalog_policy_entry};
use serde_json::{Value, json};

const NAMESPACE: &str = "official";

async fn start(frozen: bool) -> DaemonHarness {
    let (h, _fixture) = DaemonHarness::start_fast_release_authority_with(
        move |state_path, _, fixture| {
            plant_release_catalog_frozen(state_path, fixture, NAMESPACE, frozen)
        },
        |_| {},
    )
    .await
    .expect("start a node that serves bundle-release");
    h
}

async fn service(h: &DaemonHarness, item_ref: &str, parameters: Value) -> (u16, Value) {
    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": item_ref,
                "ref_bindings": {},
                "project_path": null,
                "parameters": parameters,
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                ),
            }),
        )
        .await
        .expect("post /execute");
    (status.as_u16(), body)
}

fn release_input(h: &DaemonHarness) -> Value {
    json!({
        "project_path": h.user_space.path().to_string_lossy(),
        "bundle_name": "core",
        "source_snapshot_hash": "a".repeat(64),
    })
}

/// One well-formed request per release handler that reads the namespace.
fn requests(h: &DaemonHarness) -> Vec<(&'static str, Value)> {
    vec![
        (
            "service:bundle-release/input-inspect",
            json!({
                "project_path": h.user_space.path().to_string_lossy(),
                "bundle_name": "core",
                "source_snapshot_hash": "a".repeat(64),
                "target": {},
                "build_profile": "release",
                "predecessor_set_hash": "b".repeat(64),
                "catalog_namespace": NAMESPACE,
            }),
        ),
        (
            "service:bundle-release/generation-build",
            json!({
                "release_input": release_input(h),
                "catalog_namespace": NAMESPACE,
                "bundle_publication_policy_section_digest": "c".repeat(64),
                "trust_epoch": 1,
            }),
        ),
        (
            "service:bundle-release/generation-qualify",
            json!({
                "release_input": release_input(h),
                "catalog_namespace": NAMESPACE,
                "captured_tree_manifest_hash": "d".repeat(64),
                "manifest_item_hash": "e".repeat(64),
                "signed_product_witness": "f".repeat(64),
                "build_recipe_signed_config": "g",
                "capture_recipe_signed_config": "h",
                "capture_recipe_raw_digest": "1".repeat(64),
            }),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn every_release_handler_refuses_a_frozen_namespace_with_its_code() {
    let h = start(true).await;
    for (service_ref, parameters) in requests(&h) {
        let (status, body) = service(&h, service_ref, parameters).await;
        assert_eq!(status, 409, "{service_ref}: {body:#}");
        assert_eq!(
            body["code"], "catalog_namespace_frozen",
            "{service_ref}: {body:#}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_namespace_that_is_not_frozen_goes_on_to_the_work() {
    let h = start(false).await;
    let mut answers = Vec::new();
    for (service_ref, parameters) in requests(&h) {
        let (status, body) = service(&h, service_ref, parameters).await;
        answers.push(format!("{service_ref}: {status} {body}"));
        assert_ne!(
            body["code"], "catalog_namespace_frozen",
            "{service_ref}: {body:#}"
        );
    }
    // Each service names the project with no manifest under its own code.
    for answer in &answers {
        assert!(
            answer.contains(": 422 ") && answer.contains("\"code\":\"project_manifest_missing\""),
            "{answer}"
        );
    }
    // The work refuses the snapshot no project holds with a typed 4xx of its
    // own. A 5xx or an answer with no code is a gap in that work, and the
    // answers are printed so it can be named.
    assert!(
        answers.iter().all(|answer| {
            let (_, rest) = answer.split_once(": ").unwrap();
            let status: u16 = rest.split(' ').next().unwrap().parse().unwrap();
            (400..500).contains(&status) && rest.contains("\"code\":\"")
        }),
        "the release work answered a snapshot no project holds without a typed 4xx:\n{}",
        answers.join("\n")
    );
}

/// The refusal code an error carries on its way to a caller, if any.
fn code_of(error: &anyhow::Error) -> Option<String> {
    match ryeos_app::handler_error::extract_handler_error(error)? {
        ryeos_app::handler_error::HandlerError::Structured { code, .. } => Some(code),
        _ => None,
    }
}

fn publication_section(
    publisher: &lillux::crypto::PublicKey,
    frozen: bool,
) -> ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy {
    serde_json::from_value(json!({
        "schema": 2,
        "catalogs": [catalog_policy_entry(&CatalogAuthority {
            namespace: NAMESPACE,
            publisher,
            authorized_uploaders: &[],
            frozen,
        })],
    }))
    .expect("the catalog entry parses as a policy section")
}

/// Consumer admission compiles its policy from a verified node-policy
/// snapshot and the node's pinned signers, as the stopped-node load behind
/// `ryeos bundle-set update` does. That load reads the node's own files,
/// which a real-isolation node keeps under another account, so the compiled
/// step is called with a snapshot and trust store built in this process.
fn consumer_admission(frozen: bool) -> anyhow::Result<()> {
    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[0x61; 32]).public_key();
    let operator = lillux::crypto::Ed25519SigningKey::from_seed(&[0x62; 32]).public_key();
    let signer = |key: &lillux::crypto::PublicKey| ryeos_engine::trust::TrustedSigner {
        fingerprint: lillux::crypto::fingerprint(key),
        verifying_key: key.clone(),
        label: None,
    };
    let trust =
        ryeos_engine::trust::TrustStore::from_signers(vec![signer(&publisher), signer(&operator)]);
    let snapshot = ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
        std::sync::Arc::new(publication_section(&publisher, frozen)),
    ]);
    ryeos_app::bundle_publication::consumer::CurrentConsumerPublicationPolicy::from_verified_snapshot(
        &snapshot,
        &trust,
        NAMESPACE,
        &lillux::crypto::fingerprint(&operator),
    )
    .map(|_| ())
}

/// The standalone publisher derives its policy from the node's own section.
fn standalone_publisher(frozen: bool) -> anyhow::Result<()> {
    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[0x61; 32]).public_key();
    ryeos_app::bundle_publication::standalone_publisher::StandalonePublisherPolicy::from_node_policy(
        &publication_section(&publisher, frozen),
        NAMESPACE,
    )
    .map(|_| ())
}

/// The consumer's pull admission and the standalone publisher are reached by
/// no daemon route: `bundle-set update` is a stopped-node act and the
/// publisher is its own program, so each is called at its own compiled step. The release producer's own check (`check_policy`) is reached only
/// after the release handlers' check above, so those handler answers are its
/// nearest route test.
#[test]
fn consumer_admission_refuses_a_frozen_namespace_with_its_code() {
    let refused = consumer_admission(true).expect_err("a frozen namespace is not admitted");
    assert_eq!(
        code_of(&refused).as_deref(),
        Some("catalog_namespace_frozen"),
        "{refused:#}"
    );
}

#[test]
fn the_standalone_publisher_refuses_a_frozen_namespace_with_its_code_and_serves_another() {
    let refused =
        standalone_publisher(true).expect_err("a frozen namespace gives no publisher policy");
    assert_eq!(
        code_of(&refused).as_deref(),
        Some("catalog_namespace_frozen"),
        "{refused:#}"
    );
    standalone_publisher(false)
        .unwrap_or_else(|error| panic!("a namespace that is not frozen is served: {error:#}"));
}

#[test]
fn consumer_admission_serves_a_namespace_that_is_not_frozen() {
    consumer_admission(false)
        .unwrap_or_else(|error| panic!("a namespace that is not frozen is served: {error:#}"));
}
