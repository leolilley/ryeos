//! A candidate captured after its placement thread closed raises attention
//! under the placement thread's own project, whichever project the reader has
//! open.

use ryeos_ui::test_support as test_state;

use ryeos_app::state_store::FinalizeThreadRecord;
use ryeos_ui::handlers::ui_attention::{collect_unacknowledged, counts, load_config};

const OWNER: &str = "fp:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

#[test]
fn a_candidate_captured_after_the_close_is_placed_by_its_threads_project() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_live_bundles();
    let p = tempfile::tempdir().unwrap();
    let q = tempfile::tempdir().unwrap();
    let p_root = p.path().canonicalize().unwrap();
    let q_root = q.path().canonicalize().unwrap();
    let principal = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(OWNER.strip_prefix("fp:").unwrap())
        .unwrap()
        .principal;
    let snapshot = "c".repeat(64);

    // A dedicated session's placement thread runs in P and is waiting to
    // freeze its candidate.
    state
        .state_store
        .install_dedicated_session_with_settled_approvals(
            "T-late",
            "W-late",
            "worker-late",
            OWNER,
            &p_root,
            &[],
        )
        .expect("install the dedicated session in P");
    state
        .state_store
        .with_runtime_sql_for_test(|connection| {
            connection.execute(
                "UPDATE dedicated_session
                    SET state='freezing', terminal_reason='completed', candidate_required=1
                  WHERE placement_thread_id='T-late'",
                [],
            )?;
            connection.execute(
                "UPDATE execution_workspace
                    SET state='closed', frozen_snapshot_hash=?1
                  WHERE workspace_id='W-late'",
                [&snapshot],
            )?;
            Ok(())
        })
        .unwrap();

    // The placement thread closes first.
    state
        .state_store
        .finalize_thread(
            "T-late",
            &FinalizeThreadRecord {
                status: "completed".to_owned(),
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
        .expect("close the placement thread");

    let config = load_config(&state).unwrap();
    let before = collect_unacknowledged(&state, &config, &principal, None, 50).unwrap();
    assert!(
        before.items.iter().all(|item| item["kind"] != "candidate"),
        "nothing is captured yet: {:?}",
        before.items
    );

    // The late write: the candidate binds to the closed session.
    assert!(
        state
            .state_store
            .bind_dedicated_session_candidate("T-late", &snapshot)
            .unwrap(),
        "the capture binds after the close"
    );

    let all = collect_unacknowledged(&state, &config, &principal, None, 50).unwrap();
    let candidate = all
        .items
        .iter()
        .find(|item| item["kind"] == "candidate")
        .unwrap_or_else(|| panic!("the late candidate raises attention: {:?}", all.items));
    assert_eq!(
        candidate["project_root"].as_str(),
        Some(p_root.to_string_lossy().as_ref())
    );
    let by_project = counts(&config, &all.items)["by_project"].to_string();
    assert!(
        by_project.contains(p_root.to_string_lossy().as_ref()),
        "{by_project}"
    );
    assert!(
        !by_project.contains(q_root.to_string_lossy().as_ref()),
        "{by_project}"
    );

    // With Q open the item is absent; with P open it is present.
    let under_q =
        collect_unacknowledged(&state, &config, &principal, Some(q_root.as_path()), 50).unwrap();
    assert!(
        under_q.items.iter().all(|item| item["kind"] != "candidate"),
        "{:?}",
        under_q.items
    );
    let under_p =
        collect_unacknowledged(&state, &config, &principal, Some(p_root.as_path()), 50).unwrap();
    assert!(under_p.items.iter().any(|item| item["kind"] == "candidate"));
}
