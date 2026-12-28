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
