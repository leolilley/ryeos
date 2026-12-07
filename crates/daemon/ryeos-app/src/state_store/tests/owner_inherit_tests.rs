//! A chain has one owner: the root's stamp. A child, a branch or a successor
//! that names no owner inherits it; one that names a different owner is
//! refused; a chain born before stamping stays unstamped.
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

#[test]
fn a_child_that_names_no_owner_inherits_the_chain_roots_stamp() {
    let store = test_store();
    let mut root = thread_record("T-owned-root", "T-owned-root");
    root.owner = Some(owner('a'));
    store.create_thread_for_test(&root).expect("create the root");
    store
        .create_thread_for_test(&thread_record("T-owned-child", "T-owned-root"))
        .expect("create the child");
    assert_eq!(
        store.chain_root_owner("T-owned-root").unwrap(),
        Some(owner('a'))
    );
    assert_eq!(
        birth_owner(&store, "T-owned-root", "T-owned-child"),
        Some(owner('a'))
    );
}

#[test]
fn a_child_naming_a_different_owner_than_its_root_is_refused() {
    let store = test_store();
    let mut root = thread_record("T-conflict-root", "T-conflict-root");
    root.owner = Some(owner('a'));
    store.create_thread_for_test(&root).expect("create the root");
    let mut child = thread_record("T-conflict-child", "T-conflict-root");
    child.owner = Some(owner('b'));
    let error = store
        .create_thread_for_test(&child)
        .expect_err("a second owner in one chain");
    assert!(format!("{error:#}").contains("is stamped"), "{error:#}");
}

#[test]
fn a_chain_born_before_stamping_stays_unstamped_for_its_children() {
    let store = test_store();
    store
        .create_thread_for_test(&thread_record("T-old-root", "T-old-root"))
        .expect("create the root");
    store
        .create_thread_for_test(&thread_record("T-old-child", "T-old-root"))
        .expect("create the child");
    assert_eq!(store.chain_root_owner("T-old-root").unwrap(), None);
    assert_eq!(birth_owner(&store, "T-old-root", "T-old-child"), None);
}
