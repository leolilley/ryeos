use std::collections::HashMap;

use anyhow::{Result, anyhow};
use ryeos_state::objects::{ProjectSnapshot, ProjectSnapshotLayoutSuperseded};

use super::{WalkRefusal, walk_to_target};

fn snapshot(parents: &[&str]) -> ProjectSnapshot {
    ProjectSnapshot {
        project_tree_hash: "t".repeat(64),
        effective_policy_hash: "p".repeat(64),
        message: None,
        parent_hashes: parents.iter().map(|p| p.to_string()).collect(),
        created_at: "2026-12-01T00:00:00Z".into(),
        source: ProjectSnapshot::SOURCE_SNAPSHOT_CREATE.to_string(),
        restored_from: None,
    }
}

fn history(entries: &[(&str, &[&str])]) -> HashMap<String, ProjectSnapshot> {
    entries
        .iter()
        .map(|(hash, parents)| (hash.to_string(), snapshot(parents)))
        .collect()
}

fn walk(
    entries: &HashMap<String, ProjectSnapshot>,
    head: &str,
    wanted: &str,
    limit: u64,
) -> Result<std::result::Result<(), WalkRefusal>> {
    walk_to_target(head, wanted, limit, |hash| Ok(entries.get(hash).cloned()))
}

#[test]
fn a_snapshot_in_the_history_is_found() {
    let h = history(&[("c", &["b"]), ("b", &["a"]), ("a", &[])]);
    assert_eq!(walk(&h, "c", "a", 10).unwrap(), Ok(()));
    assert_eq!(walk(&h, "c", "c", 10).unwrap(), Ok(()));
}

#[test]
fn a_snapshot_outside_the_history_is_not_in_history() {
    let h = history(&[("c", &["b"]), ("b", &[]), ("x", &[])]);
    assert_eq!(
        walk(&h, "c", "x", 10).unwrap(),
        Err(WalkRefusal::NotInHistory)
    );
}

#[test]
fn a_missing_parent_is_an_incomplete_history() {
    let h = history(&[("c", &["b"])]);
    assert_eq!(
        walk(&h, "c", "a", 10).unwrap(),
        Err(WalkRefusal::Incomplete {
            missing: "b".into()
        })
    );
}

#[test]
fn a_history_longer_than_the_limit_is_refused() {
    let h = history(&[("c", &["b"]), ("b", &["a"]), ("a", &[])]);
    assert_eq!(
        walk(&h, "c", "a", 2).unwrap(),
        Err(WalkRefusal::LimitExceeded { limit: 2 })
    );
    assert_eq!(walk(&h, "c", "a", 3).unwrap(), Ok(()));
}

#[test]
fn a_zero_limit_refuses_every_restore() {
    let h = history(&[("c", &[])]);
    assert_eq!(
        walk(&h, "c", "c", 0).unwrap(),
        Err(WalkRefusal::LimitExceeded { limit: 0 })
    );
}

#[test]
fn a_snapshot_reached_twice_is_visited_once() {
    // c merges two lines that share a base: a is reached through b and d.
    let h = history(&[("c", &["b", "d"]), ("b", &["a"]), ("d", &["a"]), ("a", &[])]);
    assert_eq!(walk(&h, "c", "a", 4).unwrap(), Ok(()));
    assert_eq!(
        walk(&h, "c", "missing-target", 4).unwrap(),
        Err(WalkRefusal::NotInHistory)
    );
}

#[test]
fn a_cycle_does_not_loop() {
    let h = history(&[("a", &["b"]), ("b", &["a"])]);
    assert_eq!(
        walk(&h, "a", "z", 10).unwrap(),
        Err(WalkRefusal::NotInHistory)
    );
}

#[test]
fn a_superseded_layout_in_the_history_is_refused_typed() {
    let result = walk_to_target("c", "a", 10, |hash| match hash {
        "c" => Ok(Some(snapshot(&["b"]))),
        _ => Err(ProjectSnapshotLayoutSuperseded { schema: 6 }.into()),
    })
    .unwrap();
    assert_eq!(result, Err(WalkRefusal::LayoutSuperseded { schema: 6 }));
}

#[test]
fn any_other_read_error_is_an_error_not_a_refusal() {
    let result = walk_to_target("c", "a", 10, |_| Err(anyhow!("io broke")));
    assert!(result.is_err());
}
