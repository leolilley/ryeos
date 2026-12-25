use super::*;

#[test]
fn the_table_matches_only_its_five_routes() {
    let hash = "a".repeat(64);
    let id = "1".repeat(32);
    let (route, captures) = match_route("/published").unwrap();
    assert_eq!(route, PublishedRoute::List);
    assert!(captures.is_empty());
    assert_eq!(match_route("/published/").unwrap().0, PublishedRoute::List);
    // The literal index route is matched before the capturing describe route.
    let (route, captures) = match_route("/published/index").unwrap();
    assert_eq!(route, PublishedRoute::Index);
    assert!(captures.is_empty());
    // So is the literal node route.
    let (route, captures) = match_route("/published/node").unwrap();
    assert_eq!(route, PublishedRoute::Node);
    assert!(captures.is_empty());
    let (route, captures) = match_route(&format!("/published/{id}")).unwrap();
    assert_eq!(route, PublishedRoute::Describe);
    assert_eq!(captures["id"], id);
    let (route, captures) = match_route(&format!("/published/{id}/blob/{hash}")).unwrap();
    assert_eq!(route, PublishedRoute::Blob);
    assert_eq!(
        (captures["id"].as_str(), captures["hash"].as_str()),
        (id.as_str(), hash.as_str())
    );
    for path in [
        format!("/published/{id}/blob"),
        format!("/published/{id}/blob/{hash}/more"),
        format!("/published/{id}/other/{hash}"),
        format!("/published//blob/{hash}"),
        "/publishedx".to_owned(),
        "/ui/api/published".to_owned(),
    ] {
        assert!(match_route(&path).is_none(), "{path}");
    }
}

#[test]
fn only_the_published_prefix_is_owned_by_the_table() {
    assert!(is_published_path("/published"));
    assert!(is_published_path("/published/abc"));
    assert!(!is_published_path("/publishedx"));
    assert!(!is_published_path("/public-key"));
    assert!(!is_published_path("/"));
}

#[test]
fn the_cap_reserves_before_serving_and_rolls_over_24_hours() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.ledger");
    let t0 = 1_800_000_000_000_i64;
    let mut ledger = ByteLedger::load(path.clone(), t0);
    assert_eq!(ledger.reserve(t0, 600, 1000).unwrap(), Ok(()));
    assert_eq!(ledger.reserve(t0 + 1, 400, 1000).unwrap(), Ok(()));
    // The next byte does not fit, and a refused reservation costs nothing.
    assert_eq!(
        ledger.reserve(t0 + 2, 1, 1000).unwrap(),
        Err(CapExhausted {
            used: 1000,
            cap: 1000
        })
    );
    assert_eq!(ledger.used(t0 + 3), 1000);
    // A restart keeps the day.
    let mut reloaded = ByteLedger::load(path.clone(), t0 + 10);
    assert_eq!(reloaded.used(t0 + 10), 1000);
    assert!(reloaded.reserve(t0 + 10, 1, 1000).unwrap().is_err());
    // After the window, the first reservation frees first.
    assert_eq!(reloaded.used(t0 + DAY_MS), 400);
    assert_eq!(reloaded.reserve(t0 + DAY_MS, 600, 1000).unwrap(), Ok(()));
    assert!(reloaded.reserve(t0 + DAY_MS, 1, 1000).unwrap().is_err());
    // Past the day, everything is free.
    assert_eq!(
        ByteLedger::load(path, t0 + 3 * DAY_MS).used(t0 + 3 * DAY_MS),
        0
    );
}

#[test]
fn the_journal_is_compacted_without_losing_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.ledger");
    let t0 = 1_800_000_000_000_i64;
    let mut ledger = ByteLedger::load(path.clone(), t0);
    for step in 0..(COMPACT_AFTER_APPENDS as i64 + 5) {
        ledger.reserve(t0 + step, 1, u64::MAX).unwrap().unwrap();
    }
    let used = ledger.used(t0 + 100_000);
    assert_eq!(used, COMPACT_AFTER_APPENDS as u64 + 5);
    assert_eq!(
        ByteLedger::load(path, t0 + 100_000).used(t0 + 100_000),
        used
    );
}

#[test]
fn a_garbled_journal_line_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("served.ledger");
    std::fs::write(
        &path,
        "1800000000000 10\nnot a line\n1800000000001 5 extra\n",
    )
    .unwrap();
    let mut ledger = ByteLedger::load(path, 1_800_000_000_002);
    assert_eq!(ledger.used(1_800_000_000_002), 10);
}

#[test]
fn a_full_limiter_answers_publication_busy_and_frees_with_the_slot() {
    let limiter = Arc::new(tokio::sync::Semaphore::new(2));
    let first = take_slot(&limiter).unwrap();
    let _second = take_slot(&limiter).unwrap();
    let busy = take_slot(&limiter).unwrap_err();
    assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.code, "publication_busy");
    assert!(busy.retry_after);
    drop(first);
    assert!(take_slot(&limiter).is_ok());
}

#[test]
fn the_index_sequence_moves_only_when_the_entries_change_and_survives_a_restart() {
    let app_root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(
        ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state(),
    )
    .unwrap();
    let first = index_sequence(app_root.path(), "aa").unwrap();
    assert_eq!(first, 1);
    assert_eq!(index_sequence(app_root.path(), "aa").unwrap(), 1);
    assert_eq!(index_sequence(app_root.path(), "bb").unwrap(), 2);
    assert_eq!(index_sequence(app_root.path(), "bb").unwrap(), 2);
    // Back to an earlier set of entries is still a change: the sequence only
    // goes up.
    assert_eq!(index_sequence(app_root.path(), "aa").unwrap(), 3);
}

#[test]
fn the_index_state_is_private_and_an_unreadable_one_is_refused_not_reset() {
    let app_root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(
        ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state(),
    )
    .unwrap();
    assert_eq!(index_sequence(app_root.path(), "aa").unwrap(), 1);
    let path = index_state_path(app_root.path());
    assert_eq!(
        lillux::permission_mode_for_test(&path).unwrap() & 0o777,
        0o600
    );

    lillux::atomic_fs::atomic_write_private(&path, b"not json").unwrap();
    let error = index_sequence(app_root.path(), "bb").unwrap_err();
    assert!(error.contains("unreadable"), "{error}");
    assert!(error.contains(&path.display().to_string()), "{error}");
    assert!(error.contains("not reset"), "{error}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"not json",
        "the state is left as it was"
    );
}

/// The shipped core no-key role's text with the read shapes in `without`
/// left out.
fn role_without(without: &[&str]) -> String {
    let shipped = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/node/roles/no-key.yaml"),
    )
    .expect("the shipped no-key role");
    let lines: Vec<&str> = shipped
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect();
    let mut kept = String::new();
    let mut at = 0;
    while at < lines.len() {
        if without
            .iter()
            .any(|shape| lines[at] == format!("  - name: ryeos.read.published.{shape}"))
        {
            at += 2;
        } else {
            kept.push_str(lines[at]);
            kept.push('\n');
            at += 1;
        }
    }
    kept
}

#[test]
fn the_gate_reads_the_no_key_role_again_for_every_request() {
    use ryeos_node_runtime::node_policy::sections::caller_roles::{
        CURRENT_SCHEMA, CallerRolesPolicy, UnknownKeyRoles,
    };
    let (_tmp, _store, mut state) = crate::test_support::build_test_state();
    state.node_policy = std::sync::Arc::new((*state.node_policy).clone().with_test_record(
        std::sync::Arc::new(CallerRolesPolicy {
            schema: CURRENT_SCHEMA,
            no_key: "published-live".to_owned(),
            unknown_key: UnknownKeyRoles {
                token: None,
                listed: None,
                open: None,
            },
        }),
    ));
    let directory = state.config.app_root.join(".ryeos/node/roles");
    std::fs::create_dir_all(&directory).unwrap();
    let write = |without: &[&str]| {
        std::fs::write(
            directory.join("published-live.yaml"),
            lillux::signature::sign_content(
                &role_without(without),
                state.identity.signing_key(),
                "#",
                None,
            ),
        )
        .unwrap();
    };

    write(&[]);
    if let Err(error) = crate::routes::invokers::none_invocation::no_key_grant_now(&state) {
        panic!("the planted no-key role is unreadable: {error:?}");
    }
    assert!(gate::require(&state, PublishedRoute::List).is_ok());
    assert!(gate::require(&state, PublishedRoute::Index).is_ok());

    // The role item is signed again without the list shape: the next request
    // for it is refused naming the capability, the index still serves, and
    // the same state is used throughout.
    write(&["list"]);
    let refused = gate::require(&state, PublishedRoute::List).unwrap_err();
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code, "missing_required_capability");
    assert_eq!(
        refused.extra,
        json!({ "required": ["ryeos.read.published.list"] })
    );
    assert!(gate::require(&state, PublishedRoute::Index).is_ok());

    // And back.
    write(&[]);
    assert!(gate::require(&state, PublishedRoute::List).is_ok());
}
