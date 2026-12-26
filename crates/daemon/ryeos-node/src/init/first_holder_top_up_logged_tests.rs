//! A node with an authority log whose first holder's grant lacks a scope, with
//! the log holding that narrowed grant: the grant is recorded through the
//! holder's own signed empty-list act, as a node set up before the scope
//! existed would have recorded it, and not by editing the file.

use super::tests::{
    SetUp, a_table_scope_the_completion_does_not_need, before_the_log, rerun, the_completion_scope,
};
use super::*;

/// The holder's grant as the file stands, recorded in the authority log by the
/// holder's own signed act that adds nothing.
fn record_the_grant_as_it_stands(node: &SetUp) {
    let replaces = node.file_digest(&node.holder);
    let plan = TopUpPlan {
        holder: node.holder.clone(),
        confirmation: confirmation_digest(&replaces, &[]).unwrap(),
        replaces,
        additions: Vec::new(),
    };
    let lock = node.lock();
    apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .unwrap();
}

/// A node whose log holds a first holder's grant that lacks `scope`.
fn with_a_logged_grant_lacking(scope: &str) -> SetUp {
    let node = super::tests::set_up_named_for_rotation();
    node.without(scope);
    before_the_log(&node);
    record_the_grant_as_it_stands(&node);
    node
}

#[test]
fn a_node_with_a_log_whose_logged_grant_lacks_the_completions_own_scope_is_shown_the_list_then_boots()
 {
    let node = with_a_logged_grant_lacking(&the_completion_scope());
    let log = |node: &SetUp| {
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(
            &node.root,
            &node.node_key.public_key(),
        )
        .unwrap()
        .entries()
        .len()
    };
    let (grant, entries) = (node.file_digest(&node.holder), log(&node));
    let shown = rerun(&node, None)
        .first_holder_scope_additions
        .expect("the list is offered");
    let needed = shown.needed_by_run.as_deref().expect("it names the cure");
    assert!(needed.contains(&the_completion_scope()), "{needed}");
    assert_eq!(
        node.file_digest(&node.holder),
        grant,
        "the grant is unchanged"
    );
    assert_eq!(log(&node), entries, "the log is unchanged");
    rerun(&node, Some(&shown.confirmation));
    super::super::verify_init_completion(&node.root)
        .expect("the node boots")
        .expect("a completion");
}

#[test]
fn a_node_with_a_log_whose_logged_grant_lacks_only_another_scope_is_shown_the_list_and_the_run_finishes()
 {
    let node = with_a_logged_grant_lacking(&a_table_scope_the_completion_does_not_need());
    let shown = rerun(&node, None)
        .first_holder_scope_additions
        .expect("the list is offered");
    assert_eq!(shown.needed_by_run, None);
    assert!(!shown.applied);
    assert!(super::super::init_completion_path(&node.root).exists());
}
