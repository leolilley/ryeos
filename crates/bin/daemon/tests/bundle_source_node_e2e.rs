//! End to end: a node on the `bundle-source` profile takes an upload to a
//! catalog namespace only from a key the catalog's policy lists.
//!
//! The node starts on the bundle-source composition and names its own key as
//! the publisher of the `official` namespace. These tests judge the uploader
//! gate, not a deployed registry: an empty catalog reads back with no head, an
//! upload from an unlisted key is refused under its own code and writes no
//! session, and an upload from the listed key opens one.

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::catalog_policy_fixture::{CatalogAuthority, plant_catalog_authority};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const NAMESPACE: &str = "official";

/// A key no test node lists as an uploader.
fn stranger() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x73; 32])
}

/// A node that publishes the `official` namespace and lists exactly
/// `uploader` (a raw 64-hex fingerprint) for it, or the fixture's own key when
/// `uploader` is `None`.
async fn start(uploader: Option<String>) -> DaemonHarness {
    start_catalog(uploader, false).await
}

/// [`start`], with the namespace frozen or not.
async fn start_catalog(uploader: Option<String>, frozen: bool) -> DaemonHarness {
    let (harness, _) = DaemonHarness::start_fast_bundle_source_with(
        move |state_path, _, fixture| {
            let publisher = fixture.node.public_key();
            let uploader = uploader
                .clone()
                .unwrap_or_else(|| lillux::crypto::fingerprint(&fixture.user.public_key()));
            plant_catalog_authority(
                state_path,
                fixture,
                &[CatalogAuthority {
                    namespace: NAMESPACE,
                    publisher: &publisher,
                    authorized_uploaders: &[uploader],
                    frozen,
                }],
            )
        },
        |_| {},
    )
    .await
    .expect("start a node on the bundle-source profile");
    harness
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
    if status.as_u16() >= 500 {
        eprintln!("node log tail:\n{}", h.stderr_tail(60));
    }
    (status.as_u16(), body)
}

/// The first value under `key`, at any depth.
fn find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|inner| find_key(inner, key))),
        Value::Array(items) => items.iter().find_map(|inner| find_key(inner, key)),
        _ => None,
    }
}

fn upload() -> Value {
    json!({
        "catalog_namespace": NAMESPACE,
        "expected_catalog_head": null,
        "objects": [],
        "blobs_base64": [],
        "blob_chunks": [],
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_catalog_has_no_head() {
    let h = start(None).await;
    let (status, body) = service(
        &h,
        "service:bundle-catalog/inspect",
        json!({ "catalog_namespace": NAMESPACE }),
    )
    .await;
    assert_eq!(status, 200, "{body:#}");
    let current = find_key(&body, "current");
    assert!(
        current.is_none_or(Value::is_null),
        "an empty catalog names a head: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_from_an_unlisted_key_is_refused_with_its_code_and_opens_no_session() {
    let stranger_fp = lillux::crypto::fingerprint(&stranger().public_key());
    let h = start(Some(stranger_fp)).await;
    let (status, body) = service(&h, "service:bundle-catalog/upload", upload()).await;
    assert_eq!(status, 403, "{body:#}");
    assert_eq!(body["code"], "catalog_uploader_not_authorized", "{body:#}");
    assert!(
        !body.to_string().contains("upload_session_id"),
        "a refused upload named a session: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_from_the_listed_key_opens_a_session() {
    let h = start(None).await;
    let (status, body) = service(&h, "service:bundle-catalog/upload", upload()).await;
    assert!(
        (200..300).contains(&status),
        "the listed key's upload was refused: {status} {body:#}"
    );
    assert!(body.to_string().contains("upload_session_id"), "{body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_from_an_unlisted_key_is_refused_with_the_same_code() {
    let stranger_fp = lillux::crypto::fingerprint(&stranger().public_key());
    let h = start(Some(stranger_fp)).await;
    let (status, body) = service(
        &h,
        "service:bundle-catalog/publish",
        json!({
            "catalog_namespace": NAMESPACE,
            "candidate_publication_attestation_hash": "a".repeat(64),
            "expected_catalog_head": null,
            "upload_session_id": "no-such-session",
        }),
    )
    .await;
    assert_eq!(status, 403, "{body:#}");
    assert_eq!(body["code"], "catalog_uploader_not_authorized", "{body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_or_publish_to_a_frozen_catalog_is_refused_with_its_own_code() {
    // The listed key, so the refusal is the freeze and not the list.
    let h = start_catalog(None, true).await;
    let (status, body) = service(&h, "service:bundle-catalog/upload", upload()).await;
    assert_eq!(status, 409, "{body:#}");
    assert_eq!(body["code"], "catalog_namespace_frozen", "{body:#}");
    let (status, body) = service(
        &h,
        "service:bundle-catalog/publish",
        json!({
            "catalog_namespace": NAMESPACE,
            "candidate_publication_attestation_hash": "a".repeat(64),
            "expected_catalog_head": null,
            "upload_session_id": "no-such-session",
        }),
    )
    .await;
    assert_eq!(status, 409, "{body:#}");
    assert_eq!(body["code"], "catalog_namespace_frozen", "{body:#}");
}
