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
