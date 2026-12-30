//! Every birth site refuses a `thread_created` with no owner stamp, under one
//! code, and a chain born before stamping gains no child or successor.
use super::*;
use chain_owner::{OwnerMode, set_owner_mode_on_this_thread};

const CODE: &str = "thread_created_without_owner";

fn refused(error: anyhow::Error) {
    assert!(format!("{error:#}").contains(CODE), "{error:#}");
}

/// A chain root born before stamping: written with no owner, as an old node did.
fn legacy_root(store: &TestStateStore, id: &str) {
    set_owner_mode_on_this_thread(OwnerMode::Legacy);
    store
        .create_thread_for_test(&thread_record(id, id))
        .expect("a legacy root");
    set_owner_mode_on_this_thread(OwnerMode::Fixture);
}

#[test]
fn a_root_that_names_no_owner_is_refused_in_production_mode() {
    let store = test_store();
    set_owner_mode_on_this_thread(OwnerMode::Strict);
    let error = store
        .create_thread_for_test(&thread_record("T-ownerless-root", "T-ownerless-root"))
        .expect_err("an ownerless root");
    set_owner_mode_on_this_thread(OwnerMode::Fixture);
    refused(error);
    assert!(store.get_thread("T-ownerless-root").unwrap().is_none());
}

#[test]
fn a_child_of_a_chain_whose_root_has_no_stamp_is_refused() {
    let store = test_store();
    legacy_root(&store, "T-legacy-root");
    let error = store
        .create_thread_for_test(&thread_record("T-legacy-child", "T-legacy-root"))
        .expect_err("a child of a legacy root");
    refused(error);
    assert!(store.get_thread("T-legacy-child").unwrap().is_none());
}

#[test]
fn a_continuation_successor_of_a_chain_whose_root_has_no_stamp_is_refused() {
    let store = test_store();
    legacy_root(&store, "T-legacy-continued");
    let successor = thread_record("T-legacy-successor", "T-legacy-continued");
    let error = store
        .create_or_get_continuation_for_test(
            &successor,
            "T-legacy-continued",
            "T-legacy-continued",
            Some("follow"),
            "request-fingerprint",
            None,
        )
        .expect_err("a successor of a legacy root");
    refused(error);
    assert!(store.get_thread("T-legacy-successor").unwrap().is_none());
}

#[test]
fn a_trace_branch_of_a_chain_whose_root_has_no_stamp_is_refused() {
    let store = test_store();
    legacy_root(&store, "T-legacy-traced");
    let error = store
        .create_trace_branch(
            &thread_record("T-legacy-branch", "T-legacy-traced"),
            json!({
                "relation": "trace_branch",
                "child_thread_id": "T-legacy-branch",
                "parent_event_ref": {"chain_root_id": "T-legacy-traced"},
                "state_anchor_ref": {"chain_root_id": "T-legacy-traced"}
            }),
        )
        .expect_err("a branch of a legacy root");
    refused(error);
    assert!(store.get_thread("T-legacy-branch").unwrap().is_none());
}

#[test]
fn a_finalize_successor_of_a_chain_whose_root_has_no_stamp_is_refused() {
    let store = test_store();
    legacy_root(&store, "T-legacy-finalized");
    let error = store
        .create_continuation_for_test(
            &thread_record("T-legacy-finalized-next", "T-legacy-finalized"),
            "T-legacy-finalized",
            "T-legacy-finalized",
            Some("follow"),
        )
        .expect_err("a finalize successor of a legacy root");
    refused(error);
    assert!(
        store
            .get_thread("T-legacy-finalized-next")
            .unwrap()
            .is_none()
    );
}

/// A running continuation (a machine cut-off, an adoption, a graph resume share
/// this one birth site).
#[test]
fn a_running_continuation_successor_of_a_chain_whose_root_has_no_stamp_is_refused() {
    let store = test_store();
    let resume = continuation_resume_context(ProjectContext::LocalPath {
        path: PathBuf::from("/work/project"),
    });
    let launch_metadata = crate::launch_metadata::RuntimeLaunchMetadata::default()
        .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
        .with_resume_context(resume.clone());
    set_owner_mode_on_this_thread(OwnerMode::Legacy);
    store
        .create_root_thread_with_events_and_launch_metadata(
            &thread_record("T-legacy-running", "T-legacy-running"),
            Vec::new(),
            Some(&launch_metadata),
        )
        .expect("a legacy running root");
    set_owner_mode_on_this_thread(OwnerMode::Fixture);
    store
        .mark_thread_running("T-legacy-running", None)
        .expect("running");
    let mut successor = thread_record("T-legacy-running-next", "T-legacy-running");
    successor.project_root = Some(PathBuf::from("/work/project"));
    successor.base_project_snapshot_hash = Some("a".repeat(64));
    successor.project_authority = resume.project_authority.clone();
    let error = store
        .create_machine_continuation(
            &successor,
            "T-legacy-running",
            "T-legacy-running",
            Some("limit"),
        )
        .expect_err("a running continuation of a legacy root");
    refused(error);
    assert!(store.get_thread("T-legacy-running-next").unwrap().is_none());
}

#[test]
fn an_in_process_child_of_a_chain_whose_root_has_no_stamp_is_refused() {
    let store = test_store();
    legacy_root(&store, "T-legacy-parent");
    let child_id = "T-legacy-in-process-child";
    let owner = store
        .register_in_process_handler(child_id)
        .expect("register in-process child owner");
    let error = store
        .create_in_process_child_with_events_and_launch_metadata(
            &in_process_child_record(child_id, "T-legacy-parent"),
            in_process_child_birth_events(),
            &in_process_launch_metadata(),
            &owner,
            json!({"child_thread_id": child_id, "spawn_reason": "dispatch"}),
        )
        .expect_err("an in-process child of a legacy root");
    refused(error);
    assert!(store.get_thread(child_id).unwrap().is_none());
}

#[test]
fn an_adoption_placed_for_the_roots_owner_is_accepted() {
    let owner = crate::state_store::fixture_owner();
    crate::state_store::chain_owner::adoption_owner_matches(&owner, &owner.to_string(), "S")
        .expect("placement owner equals the imported root's stamp");
}

#[test]
fn an_adoption_placed_for_another_owner_is_refused() {
    let owner = crate::state_store::fixture_owner();
    let other = format!("pid:v1:{}", "d".repeat(64));
    let error = crate::state_store::chain_owner::adoption_owner_matches(&owner, &other, "S")
        .expect_err("placement owner differs from the imported root's stamp");
    assert!(
        error.to_string().contains("owner_stamp_conflict"),
        "unexpected refusal: {error}"
    );
}

#[test]
fn an_adoption_placed_by_a_key_fingerprint_is_left_to_the_admission_that_resolved_it() {
    let owner = crate::state_store::fixture_owner();
    let key = format!("fp:{}", "e".repeat(64));
    crate::state_store::chain_owner::adoption_owner_matches(&owner, &key, "S")
        .expect("a key form needs the succession records the admission already used");
    crate::state_store::chain_owner::adoption_owner_matches(&owner, "not-an-owner", "S")
        .expect_err("a value that is neither a principal id nor a key is refused");
}
