use ryeos_api::test_support as test_state;

use base64::Engine as _;
use serde_json::{Value, json};
use std::sync::Arc;

use ryeos_api::handlers::{objects_closure_describe, objects_closure_get};

fn request(root: String, max_objects: usize) -> objects_closure_describe::Request {
    objects_closure_describe::Request {
        root: None,
        roots: vec![root],
        max_objects: Some(max_objects),
        max_blobs: Some(16),
        max_object_bytes: Some(1024),
        max_total_object_bytes: Some(4096),
        max_blob_bytes: Some(1024),
        max_total_blob_bytes: Some(4096),
        max_response_bytes: Some(8192),
        max_links_per_object: Some(16),
        allow_incomplete: false,
        allow_untransported_large_objects: false,
    }
}

fn store_fixture(state: &ryeos_app::state::AppState) -> (String, String, Vec<u8>) {
    let cas = lillux::cas::CasStore::new(state.state_store.cas_root().unwrap());
    let blob = b"hello closure".to_vec();
    let blob_hash = cas.store_blob(&blob).unwrap();
    let file_hash = cas
        .store_object(
            &ryeos_state::objects::ProjectFile {
                blob_hash: blob_hash.clone(),
                size: blob.len() as u64,
                normalized_mode: 0o644,
            }
            .to_value(),
        )
        .unwrap();
    let tree_hash = cas
        .store_object(
            &ryeos_state::objects::ProjectTree {
                files: std::collections::BTreeMap::from([(
                    ".ryeos/directives/test/closure.md".to_string(),
                    file_hash,
                )]),
            }
            .to_value(),
        )
        .unwrap();
    let policy_hash = cas
        .store_object(
            &ryeos_state::objects::ProjectSnapshotPolicy::new(
                ryeos_state::project_sync::ProjectSyncScope::FullProject,
                Vec::new(),
                Vec::new(),
                std::collections::BTreeMap::new(),
            )
            .unwrap()
            .to_value(),
        )
        .unwrap();
    let snapshot_hash = cas
        .store_object(&json!({
            "kind": "project_snapshot",
            "schema": ryeos_state::objects::ProjectSnapshot::SCHEMA,
            "project_tree_hash": tree_hash,
            "effective_policy_hash": policy_hash,
            "message": null,
            "parent_hashes": [],
            "created_at": "2026-05-29T00:00:00Z",
            "source": "test", "restored_from": null, }))
        .unwrap();

    (snapshot_hash, blob_hash, blob)
}

fn values<'a>(entries: &'a [Value], kind: &str) -> Vec<&'a Value> {
    entries
        .iter()
        .filter(|entry| entry.get("kind").and_then(|v| v.as_str()) == Some(kind))
        .collect()
}

#[tokio::test]
async fn closure_describe_reports_objects_and_blobs() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (snapshot_hash, blob_hash, _blob) = store_fixture(&state);

    let value = objects_closure_describe::handle_authorized(
        request(snapshot_hash.clone(), 16),
        Arc::new(state),
    )
    .await
    .unwrap();

    assert_eq!(value["complete"], true);
    assert_eq!(value["roots"], json!([snapshot_hash]));
    assert_eq!(value["object_hashes"].as_array().unwrap().len(), 4);
    assert_eq!(value["blob_hashes"], json!([blob_hash]));
}

#[tokio::test]
async fn closure_get_returns_present_entries() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (snapshot_hash, blob_hash, blob) = store_fixture(&state);

    let value = objects_closure_get::handle_authorized(request(snapshot_hash, 16), Arc::new(state))
        .await
        .unwrap();

    assert_eq!(value["closure"]["complete"], true);
    assert_eq!(value["closure"]["counts"]["objects"], 4);
    assert_eq!(value["closure"]["counts"]["blobs"], 1);

    let entries = value["entries"].as_array().unwrap();
    assert_eq!(values(entries, "object").len(), 4);

    let blob_entries = values(entries, "blob");
    assert_eq!(blob_entries.len(), 1);
    assert_eq!(blob_entries[0]["hash"], blob_hash);
    assert_eq!(
        blob_entries[0]["data"],
        base64::engine::general_purpose::STANDARD.encode(blob)
    );
}

#[tokio::test]
async fn closure_get_enforces_blob_byte_budget() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (snapshot_hash, _blob_hash, _blob) = store_fixture(&state);
    let mut req = request(snapshot_hash, 16);
    req.max_blob_bytes = Some(1);

    let err = objects_closure_get::handle_authorized(req, Arc::new(state))
        .await
        .unwrap_err();

    assert!(format!("{err:#}").contains("max_blob_bytes=1"));
}

#[tokio::test]
async fn closure_get_refuses_large_object_edges_instead_of_returning_a_partial_transport() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let cas = lillux::cas::CasStore::new(state.state_store.cas_root().unwrap());
    let state = Arc::new(state);
    let large_hash = "ab".repeat(32);
    let manifest_hash = cas
        .store_object(&json!({
            "kind": ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
            "schema": ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA,
            "entries": [{
                "path": "model.safetensors",
                "kind": "file",
                "mode": 420,
                "file_sha256": large_hash,
                "size": 5,
                "chunk_size": ryeos_state::objects::MIN_LARGE_CONTENT_CHUNK_BYTES,
                "chunk_hashes": ["cd".repeat(32)]
            }],
            "entry_count": 1,
            "total_bytes": 5
        }))
        .unwrap();

    let described = objects_closure_describe::handle_authorized(
        request(manifest_hash.clone(), 16),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(described["large_object_hashes"], json!([large_hash]));

    let error = objects_closure_get::handle_authorized(
        request(manifest_hash.clone(), 16),
        Arc::clone(&state),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot transport 1 referenced large objects")
    );

    let mut requirements_only = request(manifest_hash, 16);
    requirements_only.allow_untransported_large_objects = true;
    let value = objects_closure_get::handle_authorized(requirements_only, state)
        .await
        .unwrap();
    assert_eq!(value["closure"]["large_object_hashes"], json!([large_hash]));
    assert!(
        value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["kind"] == "object")
    );
}

#[tokio::test]
async fn closure_get_enforces_object_byte_budget() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (snapshot_hash, _blob_hash, _blob) = store_fixture(&state);
    let mut req = request(snapshot_hash, 16);
    req.max_total_object_bytes = Some(1);

    let err = objects_closure_get::handle_authorized(req, Arc::new(state))
        .await
        .unwrap_err();

    // The walk bounds each read by the aggregate bytes that remain, so the
    // first object larger than that refuses before its bytes are read.
    assert!(
        err.to_string().contains("exceeds byte limit 1"),
        "unexpected refusal: {err:#}"
    );
}

#[tokio::test]
async fn closure_get_rejects_incomplete_by_default() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let missing = "12".repeat(32);

    let err = objects_closure_get::handle_authorized(request(missing, 16), Arc::new(state))
        .await
        .unwrap_err();

    assert!(err.to_string().contains("object closure is incomplete"));
}

#[tokio::test]
async fn closure_describe_enforces_max_objects() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (snapshot_hash, _blob_hash, _blob) = store_fixture(&state);

    let err =
        objects_closure_describe::handle_authorized(request(snapshot_hash, 2), Arc::new(state))
            .await
            .unwrap_err();

    assert!(err.to_string().contains("exceeds max_objects"));
}

#[tokio::test]
async fn closure_serving_intersects_peer_ceiling_with_node_policy() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (root, _, _) = store_fixture(&state);
    let mut req = request(root.clone(), 16);
    req.max_total_blob_bytes = Some(128 * 1024 * 1024 + 1);
    let response = objects_closure_describe::handle_authorized(req, Arc::new(state))
        .await
        .unwrap();
    assert_eq!(response["complete"], true);
    assert_eq!(response["roots"], serde_json::json!([root]));
}

#[tokio::test]
async fn closure_request_root_fan_in_cannot_exceed_node_policy() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (root, _, _) = store_fixture(&state);
    let mut req = request(root.clone(), 16);
    req.roots = vec![root; 257];
    let error = objects_closure_describe::handle_authorized(req, Arc::new(state))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("root count exceeds node policy"));
}

#[tokio::test]
async fn closure_describe_enforces_exact_serialized_response_budget() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let (root, _, _) = store_fixture(&state);
    let mut req = request(root, 16);
    req.max_response_bytes = Some(1);
    let error = objects_closure_describe::handle_authorized(req, Arc::new(state))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("exceeds max_response_bytes"));
}
