use std::sync::Arc;

use super::*;
use crate::test_support::build_test_state;
use ryeos_state::NewSyncJob;

fn name(value: &str) -> ProjectName {
    ProjectName::new(value).expect("project name")
}

/// The identity of `project` owned by the principal made of `owner`'s digit.
fn identity(owner: char, project: &str) -> ProjectIdentity {
    ProjectIdentity::new(
        format!("pid:v1:{}", owner.to_string().repeat(64))
            .parse()
            .expect("owner"),
        name(project),
    )
}

/// The identity a project of this name has in these tests: owned by `a`.
fn alpha(project: &str) -> ProjectIdentity {
    identity('a', project)
}

fn filter(peer: &str, project: &str) -> MoveFilter {
    MoveFilter {
        peer: Some(peer.to_owned()),
        project: Some(alpha(project)),
        state: None,
    }
}

/// A reconcile written as the head reconcile writes it: a job named by its
/// intent's digest, stamped with when it began, created only when absent.
fn reconcile(state: &Arc<AppState>, intent: &str, remote: &str, project: &str) -> String {
    let job_id = format!("remote-project-reconcile:{intent}");
    let operation_type = MoveKind::Reconcile.operation_type();
    state
        .state_store
        .with_state_db(|db| {
            if db.get_sync_job(&job_id)?.is_none() {
                db.create_sync_job(&NewSyncJob {
                    job_id: job_id.clone(),
                    operation_type: operation_type.to_owned(),
                    operation: json!({
                        "schema": 1,
                        "operation_type": operation_type,
                        "remote": remote,
                        "project_name": project,
                        "started_at_ms": now_ms(),
                    }),
                    project_identity: Some(alpha(project).to_string()),
                    peer: Some(remote.to_owned()),
                    roots: Vec::new(),
                    heads: Vec::new(),
                    max_attempts: 1,
                })?;
            }
            Ok(())
        })
        .expect("reconcile job");
    job_id
}

fn newest_kind(state: &Arc<AppState>) -> String {
    recent_moves(state, &filter("origin", "alpha"), 1).unwrap()[0]
        .operation_type
        .clone()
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
    kind: MoveKind,
    remote: &str,
    project: &str,
    outcome: Result<Value>,
) -> String {
    let job = begin(state, kind, remote, &name(project), Some(&alpha(project))).expect("begin");
    finish(state, &job, &outcome);
    job.job_id
}

#[test]
fn a_call_naming_a_project_and_a_peer_returns_only_that_pairs_moves_newest_first() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    let first = record(&state, MoveKind::Push, "origin", "alpha", Ok(json!({})));
    record(&state, MoveKind::Push, "origin", "beta", Ok(json!({})));
    record(&state, MoveKind::Push, "mirror", "alpha", Ok(json!({})));
    let second = record(&state, MoveKind::Pull, "origin", "alpha", Ok(json!({})));
    let third = record(&state, MoveKind::SyncAi, "origin", "alpha", Ok(json!({})));

    let all = recent_moves(&state, &filter("origin", "alpha"), 10).unwrap();
    let ids: Vec<_> = all.iter().map(|job| job.job_id.as_str()).collect();
    assert_eq!(ids, [third.as_str(), second.as_str(), first.as_str()]);
    assert!(all.iter().all(|job| job.peer.as_deref() == Some("origin")));

    let last = recent_moves(&state, &filter("origin", "alpha"), 1).unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].job_id, third);
    assert_eq!(last[0].operation_type, MoveKind::SyncAi.operation_type());
    assert_eq!(last[0].state, SyncJobState::Completed);
}

#[test]
fn each_kind_of_move_is_what_a_limit_of_one_returns_in_turn() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    for kind in MoveKind::ALL {
        record(&state, kind, "origin", "alpha", Ok(json!({})));
        let last = recent_moves(&state, &filter("origin", "alpha"), 1).unwrap();
        assert_eq!(last[0].operation_type, kind.operation_type());
    }
}

#[test]
fn a_failed_move_keeps_the_refusals_own_code_and_a_plain_error_is_internal() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    record(
        &state,
        MoveKind::Push,
        "origin",
        "alpha",
        Err(typed_refusal()),
    );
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
        MoveKind::Pull,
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
    record(&state, MoveKind::Push, "origin", "alpha", Ok(json!({})));
    record(
        &state,
        MoveKind::Push,
        "mirror",
        "alpha",
        Err(typed_refusal()),
    );
    record(&state, MoveKind::Push, "origin", "beta", Ok(json!({})));

    let of_alpha = MoveFilter {
        peer: None,
        project: Some(alpha("alpha")),
        state: None,
    };
    assert_eq!(recent_moves(&state, &of_alpha, 10).unwrap().len(), 2);
    let failed = MoveFilter {
        peer: None,
        project: Some(alpha("alpha")),
        state: Some(SyncJobState::Failed),
    };
    let failed = recent_moves(&state, &failed, 10).unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].peer.as_deref(), Some("mirror"));
}

#[test]
fn a_push_a_reconcile_and_a_pull_in_one_second_read_in_the_order_they_began() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    // The ids put a reconcile ahead of any move whatever came last, so only
    // the begin stamp can order them. The pauses keep the three in distinct
    // milliseconds without crossing a second boundary on purpose.
    let tick = || std::thread::sleep(std::time::Duration::from_millis(3));
    record(&state, MoveKind::Push, "origin", "alpha", Ok(json!({})));
    tick();
    let reconciled = reconcile(&state, "aaaa", "origin", "alpha");
    tick();
    assert_eq!(newest_kind(&state), MoveKind::Reconcile.operation_type());
    let pulled = record(&state, MoveKind::Pull, "origin", "alpha", Ok(json!({})));
    assert_eq!(newest_kind(&state), MoveKind::Pull.operation_type());
    let all = recent_moves(&state, &filter("origin", "alpha"), 10).unwrap();
    let kinds: Vec<_> = all.iter().map(|job| job.operation_type.as_str()).collect();
    assert_eq!(
        kinds,
        [
            MoveKind::Pull.operation_type(),
            MoveKind::Reconcile.operation_type(),
            MoveKind::Push.operation_type(),
        ]
    );
    assert_eq!(all[0].job_id, pulled);
    assert_eq!(all[1].job_id, reconciled);
}

#[test]
fn a_repeated_identical_reconcile_is_the_old_job_and_is_not_newest_again() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    let tick = || std::thread::sleep(std::time::Duration::from_millis(3));
    record(&state, MoveKind::Push, "origin", "alpha", Ok(json!({})));
    tick();
    let first = reconcile(&state, "bbbb", "origin", "alpha");
    tick();
    record(&state, MoveKind::Push, "origin", "alpha", Ok(json!({})));
    tick();
    // The same intent names the same job, so nothing new is written: the
    // second push stays the newest move and the reconcile keeps its place.
    assert_eq!(reconcile(&state, "bbbb", "origin", "alpha"), first);
    assert_eq!(newest_kind(&state), MoveKind::Push.operation_type());
    let all = recent_moves(&state, &filter("origin", "alpha"), 10).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[1].job_id, first);
}

#[test]
fn a_project_is_matched_by_its_whole_identity_and_never_by_name() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    // Two identities with one project name, and a move recorded with no
    // identity at all.
    let own = begin(
        &state,
        MoveKind::Push,
        "origin",
        &name("alpha"),
        Some(&identity('a', "alpha")),
    )
    .unwrap();
    finish(&state, &own, &Ok(json!({})));
    let other = begin(
        &state,
        MoveKind::Push,
        "origin",
        &name("alpha"),
        Some(&identity('b', "alpha")),
    )
    .unwrap();
    finish(&state, &other, &Ok(json!({})));
    let unowned = begin(&state, MoveKind::Push, "origin", &name("alpha"), None).unwrap();
    finish(&state, &unowned, &Ok(json!({})));

    let ids = |owner: char| -> Vec<String> {
        let filter = MoveFilter {
            peer: None,
            project: Some(identity(owner, "alpha")),
            state: None,
        };
        recent_moves(&state, &filter, 10)
            .unwrap()
            .into_iter()
            .map(|job| job.job_id)
            .collect()
    };
    assert_eq!(ids('a'), std::slice::from_ref(&own.job_id));
    assert_eq!(ids('b'), std::slice::from_ref(&other.job_id));
    assert!(ids('c').is_empty());
    // With no project filter every move is listed, the unowned one too.
    let all = recent_moves(
        &state,
        &MoveFilter {
            peer: None,
            project: None,
            state: None,
        },
        10,
    )
    .unwrap();
    assert_eq!(all.len(), 3);
}

#[test]
fn a_project_read_pages_past_a_second_full_of_other_moves_of_the_project() {
    let (_dir, _store, state) = build_test_state();
    let state = Arc::new(state);
    for peer in ["one", "two"] {
        for _ in 0..3 {
            record(&state, MoveKind::Push, peer, "alpha", Ok(json!({})));
        }
    }
    let wanted = recent_moves(&state, &filter("one", "alpha"), 2).unwrap();
    assert_eq!(wanted.len(), 2);
    assert!(wanted.iter().all(|job| job.peer.as_deref() == Some("one")));
}
