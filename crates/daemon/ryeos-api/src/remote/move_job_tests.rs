use std::sync::Arc;

use super::*;
use crate::test_support::build_test_state;

fn name(value: &str) -> ProjectName {
    ProjectName::new(value).expect("project name")
}

fn filter(peer: &str, project: &str) -> MoveFilter {
    MoveFilter {
        peer: Some(peer.to_owned()),
        project: Some(name(project)),
        state: None,
    }
}

fn typed_refusal() -> anyhow::Error {
    anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
        "remote_not_configured",
        404,
        "configured remote is required",
    ))
}

/// One move of `project` with `remote`, finished with `outcome`.
fn record(
    state: &Arc<AppState>,
    kind: &str,
    remote: &str,
    project: &str,
    outcome: Result<Value>,
) -> String {
    let job = begin(state, kind, remote, &name(project)).expect("begin");
    finish(state, &job, &outcome);
    job.job_id
}

#[test]
fn a_call_naming_a_project_and_a_peer_returns_only_that_pairs_moves_newest_first() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    let first = record(&state, PUSH, "origin", "alpha", Ok(json!({})));
    record(&state, PUSH, "origin", "beta", Ok(json!({})));
    record(&state, PUSH, "mirror", "alpha", Ok(json!({})));
    let second = record(&state, PULL, "origin", "alpha", Ok(json!({})));
    let third = record(&state, SYNC_AI, "origin", "alpha", Ok(json!({})));

    let all = recent_moves(&state, &filter("origin", "alpha"), 10).unwrap();
    let ids: Vec<_> = all.iter().map(|job| job.job_id.as_str()).collect();
    assert_eq!(ids, [third.as_str(), second.as_str(), first.as_str()]);
    assert!(all.iter().all(|job| job.peer.as_deref() == Some("origin")));

    let last = recent_moves(&state, &filter("origin", "alpha"), 1).unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].job_id, third);
    assert_eq!(last[0].operation_type, SYNC_AI);
    assert_eq!(last[0].state, SyncJobState::Completed);
}

#[test]
fn each_kind_of_move_is_what_a_limit_of_one_returns_in_turn() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    for kind in [PUSH, PULL, SYNC_AI] {
        record(&state, kind, "origin", "alpha", Ok(json!({})));
        let last = recent_moves(&state, &filter("origin", "alpha"), 1).unwrap();
        assert_eq!(last[0].operation_type, kind);
    }
}

#[test]
fn a_failed_move_keeps_the_refusals_own_code_and_a_plain_error_is_internal() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    record(&state, PUSH, "origin", "alpha", Err(typed_refusal()));
    let failed = recent_moves(&state, &filter("origin", "alpha"), 1).unwrap();
    assert_eq!(failed[0].state, SyncJobState::Failed);
    assert_eq!(
        failed[0].result.as_ref().unwrap()["error_code"],
        "remote_not_configured"
    );
    assert!(
        failed[0]
            .last_error
            .as_deref()
            .unwrap()
            .contains("configured remote is required")
    );

    record(
        &state,
        PULL,
        "origin",
        "alpha",
        Err(anyhow::anyhow!("socket closed")),
    );
    let failed = recent_moves(&state, &filter("origin", "alpha"), 1).unwrap();
    assert_eq!(failed[0].result.as_ref().unwrap()["error_code"], "internal");
}

#[test]
fn a_state_filter_and_a_project_alone_narrow_the_moves() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    record(&state, PUSH, "origin", "alpha", Ok(json!({})));
    record(&state, PUSH, "mirror", "alpha", Err(typed_refusal()));
    record(&state, PUSH, "origin", "beta", Ok(json!({})));

    let alpha = MoveFilter {
        peer: None,
        project: Some(name("alpha")),
        state: None,
    };
    assert_eq!(recent_moves(&state, &alpha, 10).unwrap().len(), 2);
    let failed = MoveFilter {
        peer: None,
        project: Some(name("alpha")),
        state: Some(SyncJobState::Failed),
    };
    let failed = recent_moves(&state, &failed, 10).unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].peer.as_deref(), Some("mirror"));
}
