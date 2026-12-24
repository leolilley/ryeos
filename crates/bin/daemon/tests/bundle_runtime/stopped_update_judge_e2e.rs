//! A stopped-node bundle-set update is judged once, before anything else: a
//! key that does not hold `node.bundle.replace` on this node is refused
//! `apply_authority_capability_missing`, and the update leaves no selection,
//! authorization or completion behind. No daemon starts and no remote is
//! contacted: the refusal comes before the remote is read.

use std::path::Path;

use ryeos_node::bundle_set_update::{
    BundleSetUpdateSelection, StoppedBundleSetUpdateOperation, StoppedBundleSetUpdateRequest,
};
use ryeosd::test_support as common;

/// Every file under `root`, by path relative to it.
fn files_under(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path.strip_prefix(root).unwrap().display().to_string());
            }
        }
    }
    found.sort();
    found
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_without_the_replace_grant_is_refused_before_it_signs_anything() {
    let (_node_dir, app_root) = common::copy_core_to_temp();
    let user_dir = tempfile::tempdir().expect("temporary fixture user");
    let fixture = common::fast_fixture::populate_initialized_state_with_profile(
        &app_root,
        user_dir.path(),
        common::fast_fixture::FastFixtureProfile::Core,
    )
    .expect("prepare isolated Core fixture");
    common::fast_fixture::register_core_bundle_at_state(&app_root, &fixture)
        .expect("register prepared Core");
    common::fast_fixture::seal_initialized_state(&app_root).expect("seal the root completion");
    // After initialization the operator key's grant is narrowed to one that
    // does not hold the replace operation.
    common::fast_fixture::write_authorized_key_with_scopes(
        &app_root,
        &fixture.user,
        &fixture.node,
        &["ryeos.execute.service.health"],
    )
    .expect("narrow the operator key's grant");

    let objects = app_root.join(".ryeos/state/objects");
    let completion = app_root.join(".ryeos/config/onboarding/init-completion.json");
    let objects_before = files_under(&objects);
    let completion_before = std::fs::read(&completion).expect("root completion");

    let request = StoppedBundleSetUpdateRequest {
        schema: "ryeos.bundle-set-update-request.v1".into(),
        operation: StoppedBundleSetUpdateOperation::StoppedExactSetUpdate,
        catalog_remote: "never-read".into(),
        catalog_namespace: "official".into(),
        selection: BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash: "a".repeat(64),
            catalog_publication_hash: "b".repeat(64),
            catalog_snapshot_hash: "c".repeat(64),
            set_attestation_hash: "d".repeat(64),
            set_hash: "e".repeat(64),
        },
        operator_signing_key: ryeos_engine::roots::RuntimeRoot::new(app_root.clone())
            .operator_signing_key_path(),
        allow_catalog_rollback: false,
    };
    let refused =
        ryeos_api::remote::bundle_set_update::update_stopped_bundle_set(&app_root, request)
            .await
            .expect_err("a key without the grant is refused");
    let text = format!("{refused:#}");
    assert!(
        text.contains(ryeos_node::apply_authority::CAPABILITY_MISSING),
        "{text}"
    );
    assert!(text.contains("node.bundle.replace"), "{text}");
    assert_eq!(files_under(&objects), objects_before, "no new CAS object");
    assert_eq!(
        std::fs::read(&completion).expect("root completion"),
        completion_before,
        "the completion is unchanged"
    );
}
