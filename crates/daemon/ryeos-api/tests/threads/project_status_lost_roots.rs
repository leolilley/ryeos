//! `project/status` on a stored head that holds a root the node's sync table
//! has since lost still answers, and names each such root.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handlers::project_status::DESCRIPTOR;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_state::objects::{ProjectFile, ProjectSnapshot, ProjectTree};
use ryeos_state::project_sync::ProjectSyncScope;
use serde_json::{Value, json};

const CAP: &str = "ryeos.execute.service.project/status";

fn local_operator(state: &AppState) -> HandlerContext {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    ryeos_app::test_support_grants::judged_at_scope_any(
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec![CAP.to_owned()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        CAP,
    )
}

/// Deploy a snapshot holding `paths` for a live project directory, and ask for
/// its status.
async fn status_of(paths: &[&str]) -> Value {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let project = tempfile::tempdir().unwrap();
    let canonical = project.path().canonicalize().unwrap();
    let canonical_str = canonical.to_str().unwrap().to_owned();

    let policy = ryeos_state::project_sync::capture_snapshot_policy(
        &canonical,
        &state.ignore_matcher,
        ProjectSyncScope::AiOnly,
    )
    .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let cas = authority.cas_store().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let mut files = std::collections::BTreeMap::new();
    for path in paths {
        let bytes = format!("content of {path}");
        let file = ProjectFile {
            blob_hash: cas.store_blob(bytes.as_bytes()).unwrap(),
            size: bytes.len() as u64,
            normalized_mode: 0o644,
        };
        files.insert(
            (*path).to_owned(),
            cas.store_object(&file.to_value()).unwrap(),
        );
    }
    let tree = ProjectTree { files };
    let snapshot = ProjectSnapshot {
        project_tree_hash: cas.store_object(&tree.to_value()).unwrap(),
        effective_policy_hash: cas.store_object(&policy.to_value()).unwrap(),
        message: None,
        parent_hashes: Vec::new(),
        created_at: "2026-12-01T00:00:00Z".to_owned(),
        source: ProjectSnapshot::SOURCE_SNAPSHOT_CREATE.to_owned(),
        restored_from: None,
    };
    let head = cas.store_object(&snapshot.to_value()).unwrap();
    let project_hash = ryeos_state::refs::deployed_project_key(&canonical_str);
    state
        .state_store
        .with_state_db(|db| {
            db.write_deployed_project_ref(
                &project_hash,
                &head,
                &ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity),
                &guard,
            )
        })
        .unwrap();
    drop(guard);

    let ctx = local_operator(&state);
    ryeos_app::state::test_support::call_service(
        &DESCRIPTOR,
        json!({"project_path": canonical_str}),
        ctx,
        Arc::new(state),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_head_holding_a_lost_root_answers_and_names_the_root() {
    let answer = status_of(&[".ryeos/knowledge/kept.md", ".ryeos/lostroot/note.md"]).await;
    assert_eq!(answer["deployed"], json!(true));
    assert_eq!(answer["tree_entries"], json!(2));
    assert_eq!(answer["lost_roots"], json!([".ryeos/lostroot"]));
}

#[tokio::test]
async fn a_head_with_no_lost_root_lists_nothing() {
    let answer = status_of(&[".ryeos/knowledge/kept.md"]).await;
    assert_eq!(answer["deployed"], json!(true));
    assert_eq!(answer["lost_roots"], json!([]));
}

#[test]
fn the_field_is_declared_in_the_service_disclosure() {
    let service: Value = serde_yaml::from_str(include_str!(
        "../../../../../bundles/core/.ryeos/services/project/status.yaml"
    ))
    .unwrap();
    let disclosed = service["disclosure"]["principal"].as_array().unwrap();
    assert!(disclosed.contains(&json!("/lost_roots/*")));
}
