//! A fact that reaches attention after a run closed is placed by the run's own
//! recorded project, whichever project the reader has open; a run with no
//! project carries none and shows in the running block.

use ryeos_ui::test_support as test_state;

use ryeos_app::state::AppState;
use ryeos_app::state_store::{FinalizeThreadRecord, NewThreadRecord};
use ryeos_state::objects::{
    CapturedItemTrustClass, CapturedNodeHistoryPolicyProvenance, CapturedPolicyProvenance,
    CapturedThreadHistoryPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
    LiveFilesystemConfinement, LiveProjectAccess, ThreadHistoryRetention,
};
use ryeos_ui::handlers::ui_attention::{collect_unacknowledged, load_config, running};
use std::path::PathBuf;
use test_state::build_test_state_with_live_bundles;

fn policy() -> CapturedThreadHistoryPolicy {
    CapturedThreadHistoryPolicy {
        retention: ThreadHistoryRetention::Durable,
        canonical_item_ref: "directive:test/late".into(),
        item_content_hash: "a".repeat(64),
        item_signer_fingerprint: Some("a".repeat(64)),
        item_trust_class: CapturedItemTrustClass::Trusted,
        kind_schema_content_hash: "a".repeat(64),
        resolved_from: CapturedPolicyProvenance::NodeDefault {
            node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
        },
    }
}

fn thread(state: &AppState, thread_id: &str, requested_by: &str, root: Option<PathBuf>) {
    let authority = match &root {
        Some(root) => ExecutionProjectAuthority::live(
            root.clone(),
            root.to_string_lossy().into_owned(),
            LiveProjectAccess::ReadWrite,
            LiveFilesystemConfinement::UnconfinedHost,
            EnvironmentAuthority::None,
            vec!["project".to_owned()],
        )
        .unwrap(),
        None => ExecutionProjectAuthority::Projectless {
            environment: EnvironmentAuthority::None,
        },
    };
    state
        .state_store
        .create_thread_for_test(&NewThreadRecord {
            thread_id: thread_id.into(),
            chain_root_id: thread_id.into(),
            kind: "directive".into(),
            item_ref: "directive:test/late".into(),
            executor_ref: "test/executor".into(),
            launch_mode: "wait".into(),
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            upstream_thread_id: None,
            requested_by: Some(requested_by.into()),
            backend_kind: None,
            project_root: root,
            project_authority: authority,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(policy()),
            owner: ryeos_engine::trust::SuccessionGraph::default()
                .ownership_of(requested_by.strip_prefix("fp:").unwrap())
                .ok()
                .map(|owner| owner.principal),
        })
        .unwrap();
}

fn close_failed(state: &AppState, thread_id: &str) {
    state
        .state_store
        .finalize_thread(
            thread_id,
            &FinalizeThreadRecord {
                status: "failed".to_owned(),
                outcome_code: None,
                result_json: None,
                error_json: None,
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .unwrap();
}

#[test]
fn a_late_fact_is_placed_by_the_runs_project_not_the_open_one() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = build_test_state_with_live_bundles();
    let operator = test_state::local_operator_context(&state, Vec::new());
    let identity = operator.fingerprint.clone();
    let principal = state
        .engine
        .trust_store
        .owner_for(&identity)
        .expect("the operator's owner")
        .principal;
    let p = tempfile::tempdir().unwrap();
    let q = tempfile::tempdir().unwrap();

    // A run in P is open, then closes failed: the closing fact is the late one.
    thread(&state, "T-in-p", &identity, Some(p.path().to_path_buf()));
    close_failed(&state, "T-in-p");
    // A run with no project, still running.
    thread(&state, "T-nowhere", &identity, None);

    let config = load_config(&state).unwrap();

    // Reader with no project filter: the item names P, and only P is counted.
    let all = collect_unacknowledged(&state, &config, &principal, None, 50).unwrap();
    assert_eq!(all.items.len(), 1);
    let item = &all.items[0];
    assert_eq!(item["id"], "failed_run:T-in-p");
    assert_eq!(
        item["project_root"].as_str(),
        Some(p.path().to_string_lossy().as_ref())
    );

    // Reader with Q open: the late fact does not appear under Q.
    let under_q = collect_unacknowledged(&state, &config, &principal, Some(q.path()), 50).unwrap();
    assert!(under_q.items.is_empty(), "{:?}", under_q.items);
    // With P open it does.
    let under_p = collect_unacknowledged(&state, &config, &principal, Some(p.path()), 50).unwrap();
    assert_eq!(under_p.items.len(), 1);

    // The projectless run is in the running block with no project, and is not
    // counted under Q.
    let running_all = running(&state, &config, &principal, None, 50).unwrap();
    let items = running_all["items"].as_array().unwrap();
    let nowhere = items
        .iter()
        .find(|entry| entry["subject"]["chain_root_id"] == "T-nowhere")
        .unwrap_or_else(|| panic!("projectless run is running: {running_all}"));
    assert!(nowhere["project_root"].is_null(), "{nowhere}");
    let running_q = running(&state, &config, &principal, Some(q.path()), 50).unwrap();
    assert_eq!(running_q["count"], 0, "{running_q}");
}
