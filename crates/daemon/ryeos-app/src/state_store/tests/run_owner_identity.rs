//! `run_owner_identity` (AR-33a acceptances 1, 2, 3, 5 and 6): every run
//! carries its owner identity, and the work that grows a chain copies the
//! root's stamp. This file holds the cases no other test proves; the rest are
//! proved where they already are, and this index names each one.
//!
//! Owner and authority always come from the caller that registers or
//! launches, never from the file a schedule or an item is declared in.
//!
//! Acceptance 1 (a schedule runs under its registrar's grant; narrowing
//! narrows or refuses; removal stops it):
//! - `launch_authority_tests`: `a_schedule_capability_outside_the_live_grant_is_typed_narrowed`,
//!   `a_removed_grant_is_refused_as_missing`, `a_tombstoned_grant_is_refused`,
//!   `an_expired_grant_is_refused`,
//!   `a_schedule_reaches_every_owner_only_while_its_live_grant_is_scope_any`.
//! - `crates/bin/daemon/tests/scheduler_authority_e2e.rs`:
//!   `revoked_grant_pauses_schedule_with_typed_outcome` (a real daemon).
//!
//! Acceptance 2 (each launch re-checks through the one check):
//! - `launch_authority_tests`: `a_callback_start_is_judged_as_the_jobs_own_key`,
//!   `every_capability_a_launch_needs_is_judged_by_the_live_grant`,
//!   `an_unattended_launch_lacks_a_request_fact_and_says_so`.
//! - Here: `a_successor_after_a_key_changed_still_carries_the_roots_owner`
//!   (an owner is an identity id, not a key).
//!
//! Acceptance 1, a schedule a project snapshot declares cannot give itself
//! authority: `ryeos-scheduler-service`
//! `project::deploy_recovery_tests::run_owner_identity_a_declared_schedule_cannot_give_itself_authority`.
//!
//! Acceptance 2, a resume, a recovery and a scheduled fire each re-check at
//! launch: `crates/engine/ryeos-executor/tests/guards/launch_gate_guard.rs`
//! `every_gated_entry_still_calls_the_gate` and `in_every_gated_entry_the_gate_comes_first`
//! (its table names `run_existing_recovered_thread` and the scheduler's
//! `dispatch_fire`, each gated before any row write or spawn).
//!
//! Acceptance 3 (receipts only): `launch_authority_tests::run_owner_identity_the_node_key_acts_with_no_authority_of_its_own`.
//!
//! Acceptance 4 (the node proof, a two-fire schedule with a grant change
//! between fires): `crates/bin/daemon/tests/scheduler_authority_e2e.rs`
//! `a_grant_change_between_two_fires_stops_the_second` (a real daemon).
//!
//! Acceptance 3 (a), a node-owned maintenance fire goes through the one check:
//! `launch_authority_tests::run_owner_identity_a_node_owned_maintenance_fire_goes_through_the_one_check`
//! (the node key's grant admits the fire and refuses a capability outside it;
//! the stamp is the node's own principal), with the shipped role's content in
//! `shipped_roles::the_shipped_node_own_role_holds_only_the_node_acts_on_itself`
//! and the daemon's admission in `cleanup_e2e::the_node_own_gc_entry_admits_the_node_key`.
//!
//! Acceptance 3, a node-owned run takes the node's identity and no grant:
//! `scheduled_execution_authority::tests::node_owned_schedule_pins_no_grant` and
//! `crates/bin/daemon/tests/node_misc/scheduler_owner_identity_e2e.rs`
//! `a_node_owned_schedule_is_paused_only_by_a_scope_that_reaches_the_node`.
//!
//! Acceptance 5 (every kind of born thread carries the root's stamp; none
//! without one):
//! - Refusals: `owner_refusal_tests` (child, continuation, trace branch,
//!   finalize successor, running continuation, in-process child, adoption).
//! - Inheritance: `owner_inherit_tests::a_child_that_names_no_owner_inherits_the_chain_roots_stamp`
//!   and here the trace branch, the finalize successor, the continuation a
//!   resume or a request makes, the running continuation (a recovery, an
//!   adoption, a graph resume) and the in-process child a worker turn makes.
//!
//! Acceptance 6 (a failed owner lookup is a typed 503 and nothing is saved):
//! `thread_lifecycle::tests::a_root_whose_owner_lookup_cannot_run_is_refused_typed_and_never_stamped_unowned`,
//! and its store read-back `run_owner_identity_a_root_refused_for_a_failed_owner_lookup_leaves_no_thread_behind`.
use super::*;

fn owner(byte: char) -> ryeos_state::principal_id::PrincipalId {
    format!("pid:v1:{}", byte.to_string().repeat(64))
        .parse()
        .expect("a principal id")
}

fn birth_owner(
    store: &TestStateStore,
    chain: &str,
    thread: &str,
) -> Option<ryeos_state::principal_id::PrincipalId> {
    let birth = store
        .replay_events(chain, Some(thread), None, 8, 1024 * 1024)
        .expect("replay the thread's events")
        .events
        .into_iter()
        .find(|event| event.event_type == ryeos_state::event_types::THREAD_CREATED)
        .expect("the birth event");
    ryeos_state::owner_stamp::read(&birth.payload).expect("a readable stamp")
}

fn owned_root(store: &TestStateStore, id: &str) {
    let mut root = thread_record(id, id);
    root.owner = Some(owner('a'));
    store.create_thread_for_test(&root).expect("the root");
}

#[test]
fn a_trace_branch_carries_the_roots_owner() {
    let store = test_store();
    owned_root(&store, "T-roi-traced");
    store
        .create_trace_branch(
            &thread_record("T-roi-branch", "T-roi-traced"),
            json!({
                "relation": "trace_branch",
                "child_thread_id": "T-roi-branch",
                "parent_event_ref": {"chain_root_id": "T-roi-traced"},
                "state_anchor_ref": {"chain_root_id": "T-roi-traced"}
            }),
        )
        .expect("the branch");
    assert_eq!(
        birth_owner(&store, "T-roi-traced", "T-roi-branch"),
        Some(owner('a'))
    );
}

#[test]
fn a_finalize_successor_carries_the_roots_owner() {
    let store = test_store();
    owned_root(&store, "T-roi-finalized");
    store
        .create_continuation_for_test(
            &thread_record("T-roi-finalized-next", "T-roi-finalized"),
            "T-roi-finalized",
            "T-roi-finalized",
            Some("follow"),
        )
        .expect("the successor");
    assert_eq!(
        birth_owner(&store, "T-roi-finalized", "T-roi-finalized-next"),
        Some(owner('a'))
    );
}

#[test]
fn a_successor_after_a_key_changed_still_carries_the_roots_owner() {
    let store = test_store();
    owned_root(&store, "T-roi-rotated");
    // The chain was born for the key `fp:test`. A later link names another
    // key (a rotated successor, a different caller): the owner is the
    // identity the root stamped, never the key the link names.
    let mut child = thread_record("T-roi-rotated-child", "T-roi-rotated");
    child.requested_by = Some(format!("fp:{}", "c".repeat(64)));
    store.create_thread_for_test(&child).expect("the child");
    assert_eq!(
        birth_owner(&store, "T-roi-rotated", "T-roi-rotated-child"),
        Some(owner('a'))
    );
    assert_eq!(
        store.chain_root_owner("T-roi-rotated").unwrap(),
        Some(owner('a'))
    );
}

#[test]
fn a_continuation_with_a_request_fingerprint_carries_the_roots_owner() {
    // The birth site a resume and a continuation request share.
    let store = test_store();
    owned_root(&store, "T-roi-resumed");
    store
        .create_or_get_continuation_for_test(
            &thread_record("T-roi-resumed-next", "T-roi-resumed"),
            "T-roi-resumed",
            "T-roi-resumed",
            Some("follow"),
            "request-fingerprint",
            None,
        )
        .expect("the continuation");
    assert_eq!(
        birth_owner(&store, "T-roi-resumed", "T-roi-resumed-next"),
        Some(owner('a'))
    );
}

#[test]
fn a_running_continuation_successor_carries_the_roots_owner() {
    // A machine cut-off, an adoption and a graph resume share this birth
    // site: the recovery successor is the same owner's run.
    let store = test_store();
    let resume = continuation_resume_context(ProjectContext::LocalPath {
        path: PathBuf::from("/work/project"),
    });
    let launch_metadata = crate::launch_metadata::RuntimeLaunchMetadata::default()
        .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
        .with_resume_context(resume.clone());
    let mut root = thread_record("T-roi-cut", "T-roi-cut");
    root.owner = Some(owner('a'));
    store
        .create_root_thread_with_events_and_launch_metadata(
            &root,
            Vec::new(),
            Some(&launch_metadata),
        )
        .expect("the root");
    store
        .mark_thread_running("T-roi-cut", None)
        .expect("running");
    let mut successor = thread_record("T-roi-cut-next", "T-roi-cut");
    successor.project_root = Some(PathBuf::from("/work/project"));
    successor.base_project_snapshot_hash = Some("a".repeat(64));
    successor.project_authority = resume.project_authority.clone();
    store
        .create_machine_continuation(&successor, "T-roi-cut", "T-roi-cut", Some("limit"))
        .expect("the successor");
    assert_eq!(
        birth_owner(&store, "T-roi-cut", "T-roi-cut-next"),
        Some(owner('a'))
    );
}

#[test]
fn an_in_process_child_carries_the_roots_owner() {
    // A worker turn's in-process child is born under the chain's owner.
    let store = test_store();
    owned_root(&store, "T-roi-parent");
    let child_id = "T-roi-in-process";
    let handler = store
        .register_in_process_handler(child_id)
        .expect("register in-process child owner");
    let (_events, _unspawned) = store
        .create_in_process_child_with_events_and_launch_metadata(
            &in_process_child_record(child_id, "T-roi-parent"),
            in_process_child_birth_events(),
            &in_process_launch_metadata(),
            &handler,
            json!({"child_thread_id": child_id, "spawn_reason": "dispatch"}),
        )
        .expect("the child");
    assert_eq!(
        birth_owner(&store, "T-roi-parent", child_id),
        Some(owner('a'))
    );
}
