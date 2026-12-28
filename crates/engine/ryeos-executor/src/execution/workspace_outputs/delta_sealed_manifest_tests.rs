//! A workspace-output delta is judged against the ordinary manifest figure
//! its root was sealed with at launch. The delta reads no node policy, so a
//! policy the owner raises or lowers afterwards changes nothing here.

use super::*;
use ryeos_isolation_protocol::WorkspaceMutationKind;
use ryeos_state::external_content::content_tier::{
    CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD, ContentTierBoundExceeded,
};
use ryeos_state::external_content::products::ProductBounds;
use ryeos_state::ignore::{IgnoreConfig, IgnoreMatcher};
use ryeos_state::objects::workspace_output_capture::WORKSPACE_OUTPUT_PARTITION_SCHEMA;
use std::ffi::OsStr;
use std::io::Write as _;

fn snapshot_policy() -> ProjectSnapshotPolicy {
    let matcher = IgnoreMatcher::from_config(&IgnoreConfig { patterns: vec![] }).unwrap();
    ProjectSnapshotPolicy::from_matcher(
        ryeos_state::project_sync::ProjectSyncScope::FullProject,
        &matcher,
    )
    .unwrap()
}

fn sealed_partition(
    policy: &ProjectSnapshotPolicy,
    sealed_manifest_bytes: u64,
) -> WorkspaceOutputPartition {
    let bounds = ProductBounds {
        maximum_entries: 32,
        maximum_depth: 8,
        maximum_file_bytes: 1024,
        maximum_total_bytes: 4096,
    };
    let mut partition = WorkspaceOutputPartition {
        schema: WORKSPACE_OUTPUT_PARTITION_SCHEMA.to_owned(),
        recipe_binding: "product_recipe".to_owned(),
        recipe_ref: "config:test/outputs".to_owned(),
        recipe_raw_content_digest: "a".repeat(64),
        declarations_hash: "b".repeat(64),
        project_snapshot_policy_hash: ryeos_state::objects::canonical_value_digest(
            &policy.to_value(),
        )
        .unwrap(),
        roots: vec![WorkspaceOutputRoot {
            name: "runtime".to_owned(),
            path: "products/runtime".to_owned(),
            storage: ProductStorage::Content,
            declared_bounds: bounds.clone(),
            effective_bounds: bounds,
            effective_blob_file_bytes: 32 * 1024 * 1024,
            effective_manifest_bytes: sealed_manifest_bytes,
        }],
        products: Vec::new(),
        partition_identity: "0".repeat(64),
        capture_policy_digest: "0".repeat(64),
    };
    partition.partition_identity = partition.derived_partition_identity().unwrap();
    partition.capture_policy_digest = partition.derived_capture_policy_digest(policy).unwrap();
    partition.validate().unwrap();
    partition
}

#[test]
fn a_delta_is_judged_against_the_manifest_figure_its_root_was_sealed_with() {
    let temporary = tempfile::tempdir().unwrap();
    let state = ryeos_app::test_support::TestState::open(
        temporary.path(),
        std::sync::Arc::new(ryeos_state::TrustStore::new()),
    )
    .unwrap();
    let authority = state.pinned_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let mut stage = authority
        .require_recovery()
        .unwrap()
        .begin_staged_cas_roots_admitted(&guard, "sealed-manifest-delta-test")
        .unwrap();
    let upper_dir = tempfile::tempdir().unwrap();
    let upper = lillux::PinnedDirectory::open(upper_dir.path())
        .unwrap()
        .unwrap();
    upper
        .create_child(OsStr::new("products"), 0o755)
        .unwrap()
        .create_child(OsStr::new("runtime"), 0o755)
        .unwrap()
        .open_regular_create(OsStr::new("new"), true, false, 0o644)
        .unwrap()
        .write_all(b"new bytes")
        .unwrap();
    let mutation = |path: &str, kind| WorkspaceMutation {
        path: path.to_owned(),
        kind,
        normalized_mode: None,
        size: None,
        content_hash: None,
        target: None,
    };
    let mutations = vec![
        mutation("products", WorkspaceMutationKind::EnsureDirectory),
        mutation("products/runtime", WorkspaceMutationKind::EnsureDirectory),
        WorkspaceMutation {
            normalized_mode: Some(0o644),
            size: Some(9),
            content_hash: Some(lillux::cas::sha256_hex(b"new bytes")),
            ..mutation("products/runtime/new", WorkspaceMutationKind::UpsertRegular)
        },
    ];
    let policy = snapshot_policy();
    let mut delta = |sealed: u64| {
        apply_output_delta(
            &authority,
            &guard,
            &mut stage,
            &upper,
            &sealed_partition(&policy, sealed),
            &policy,
            None,
            &mutations,
        )
    };

    let admitted = delta(1024 * 1024).unwrap();
    let State::Captured { manifest_hash, .. } = &admitted["runtime"] else {
        panic!("runtime output was not captured");
    };
    let cas = authority.cas_store().unwrap();
    let stored =
        ryeos_state::object_closure::load_exact_cas_object_with_cas(&cas, manifest_hash, 1 << 20)
            .unwrap();
    let length = lillux::canonical_json(&stored).unwrap().len() as u64;

    // Sealed at the manifest's own length: admitted, the same manifest.
    assert_eq!(delta(length).unwrap(), admitted);
    // Sealed one byte under: refused, naming the field, whatever the node's
    // policy says now.
    let error = delta(length - 1).unwrap_err();
    let refused = ContentTierBoundExceeded::in_chain(&error)
        .unwrap_or_else(|| panic!("not a content-tier refusal: {error:#}"));
    assert_eq!(refused.field, CONTENT_TIER_MAX_MANIFEST_BYTES_FIELD);
    assert_eq!((refused.observed, refused.bound), (length, length - 1));
}
