//! The release a request's guard runs when it drops without a launch.
use super::*;

/// A request's guard over a constructing workspace, carrying the release the
/// executor installs.
fn guard_with_release(
    store: &TestStateStore,
    executions: &Path,
    workspace_id: &str,
) -> Arc<crate::temp_dir_guard::TempDirGuard> {
    let root = executions.join(workspace_id);
    let guard = crate::temp_dir_guard::TempDirGuard::new(root);
    guard.preserve_for_explicit_cleanup();
    let token = store.mint_workspace_release_token(workspace_id).unwrap();
    let release_store = Arc::clone(store);
    let id = workspace_id.to_owned();
    let executions_root = executions.to_path_buf();
    guard.release_on_last_drop(move || {
        release_store.release_unclaimed_on_drop(id.clone(), token, executions_root.clone());
    });
    Arc::new(guard)
}

fn wait_for_workspace_state(
    store: &StateStore,
    workspace_id: &str,
    wanted: runtime_db::WorkspaceState,
) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if store
            .execution_workspace(workspace_id)
            .unwrap()
            .is_some_and(|record| record.state == wanted)
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

#[test]
fn dropping_an_unclaimed_guard_retires_its_workspace() {
    let store = test_store();
    let executions = tempdir().unwrap();
    let root = constructing_workspace(&store, executions.path(), "drop-unclaimed");
    let guard = guard_with_release(&store, executions.path(), "drop-unclaimed");

    drop(guard);

    assert!(wait_for_workspace_state(
        &store,
        "drop-unclaimed",
        runtime_db::WorkspaceState::Closed
    ));
    assert!(!root.exists());
}

#[test]
fn a_guard_with_two_holders_releases_nothing_until_the_last_one_drops() {
    let store = test_store();
    let executions = tempdir().unwrap();
    let root = constructing_workspace(&store, executions.path(), "drop-two-holders");
    let first = guard_with_release(&store, executions.path(), "drop-two-holders");
    let second = Arc::clone(&first);

    drop(first);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(root.join("project/file").exists());
    assert_eq!(
        workspace_state(&store, "drop-two-holders"),
        runtime_db::WorkspaceState::Constructing
    );

    drop(second);
    assert!(wait_for_workspace_state(
        &store,
        "drop-two-holders",
        runtime_db::WorkspaceState::Closed
    ));
    assert!(!root.exists());
}

#[test]
fn a_second_request_on_one_checkout_is_refused_and_the_launched_one_keeps_its_workspace() {
    let store = test_store();
    let executions = tempdir().unwrap();
    let root = constructing_workspace(&store, executions.path(), "drop-concurrent");
    let launched = guard_with_release(&store, executions.path(), "drop-concurrent");

    // The second request adopts the row, sees it is not freshly Reserved and
    // is refused by the executor before it builds or holds any guard, so it
    // has nothing to release and cannot disturb the first request's row.
    store
        .reserve_execution_workspace("drop-concurrent", &"a".repeat(64), root.to_str().unwrap())
        .unwrap();
    assert_ne!(
        workspace_state(&store, "drop-concurrent"),
        runtime_db::WorkspaceState::Reserved
    );
    assert_eq!(
        workspace_state(&store, "drop-concurrent"),
        runtime_db::WorkspaceState::Constructing
    );

    // The first request launches: its claim lands, then its guard drops.
    store
        .lock()
        .unwrap()
        .runtime_db
        .claim_workspace_construction("drop-concurrent", "T-launched", "owner")
        .unwrap();
    drop(launched);
    std::thread::sleep(std::time::Duration::from_millis(300));

    assert!(root.join("project/file").exists());
    assert_eq!(
        workspace_state(&store, "drop-concurrent"),
        runtime_db::WorkspaceState::Constructing
    );
}

#[test]
fn closing_the_store_right_after_an_unclaimed_drop_waits_for_the_release() {
    // The release thread holds the store; close needs sole ownership, so it
    // must wait for the thread instead of refusing with a live owner.
    for round in 0..20 {
        let store = test_store();
        let executions = tempdir().unwrap();
        let id = format!("close-race-{round}");
        let root = constructing_workspace(&store, executions.path(), &id);
        let guard = guard_with_release(&store, executions.path(), &id);

        drop(guard);
        drop(store); // closes; panics when a release still holds the store

        // The release finished before close completed.
        assert!(!root.exists(), "round {round}: the root was not retired");
    }
}
