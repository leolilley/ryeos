use std::cell::RefCell;

use super::*;

/// Facts that record which reads were made, and panic on one a scope must not
/// make.
struct Facts {
    exists: bool,
    in_history: bool,
    holders: Vec<RetainedSnapshotHolder>,
    reads: RefCell<Vec<&'static str>>,
}

impl Facts {
    fn new() -> Self {
        Self {
            exists: false,
            in_history: false,
            holders: Vec::new(),
            reads: RefCell::new(Vec::new()),
        }
    }
    fn holder(mut self, owner: Option<&str>) -> Self {
        self.holders.push(RetainedSnapshotHolder {
            thread_id: "T-held".to_string(),
            owner: owner.map(str::to_string),
        });
        self
    }
}

impl ReachFacts for Facts {
    fn snapshot_exists(&self) -> Result<bool, ProjectSourceError> {
        self.reads.borrow_mut().push("exists");
        Ok(self.exists)
    }
    fn in_own_head_history(&self) -> Result<bool, ProjectSourceError> {
        self.reads.borrow_mut().push("history");
        Ok(self.in_history)
    }
    fn retained_holders(&self) -> Result<Vec<RetainedSnapshotHolder>, ProjectSourceError> {
        self.reads.borrow_mut().push("holders");
        Ok(self.holders.clone())
    }
    fn own_owner(&self) -> Result<String, ProjectSourceError> {
        Ok("pid:v1:caller".to_string())
    }
}

#[test]
fn a_caller_without_the_capability_reaches_nothing_and_reads_nothing() {
    let mut facts = Facts::new().holder(Some("pid:v1:caller"));
    facts.exists = true;
    facts.in_history = true;
    assert!(!judge(None, &facts).unwrap());
    assert!(facts.reads.borrow().is_empty());
}

#[test]
fn scope_any_reaches_a_snapshot_the_node_holds_and_walks_no_head() {
    let mut facts = Facts::new();
    facts.exists = true;
    assert!(judge(Some(ReachScope::Any), &facts).unwrap());
    assert_eq!(*facts.reads.borrow(), vec!["exists"]);
}

#[test]
fn scope_any_refuses_a_snapshot_the_node_does_not_hold() {
    let facts = Facts::new();
    assert!(!judge(Some(ReachScope::Any), &facts).unwrap());
}

#[test]
fn scope_own_reaches_a_retained_run_of_its_own_identity_without_a_walk() {
    let facts = Facts::new().holder(Some("pid:v1:caller"));
    assert!(judge(Some(ReachScope::Own), &facts).unwrap());
    assert_eq!(*facts.reads.borrow(), vec!["holders"]);
}

#[test]
fn scope_own_does_not_reach_another_identitys_retained_run() {
    let facts = Facts::new().holder(Some("pid:v1:other")).holder(None);
    assert!(!judge(Some(ReachScope::Own), &facts).unwrap());
    assert_eq!(*facts.reads.borrow(), vec!["holders", "history"]);
}

#[test]
fn scope_own_reaches_a_snapshot_in_its_own_head_history() {
    let mut facts = Facts::new();
    facts.in_history = true;
    assert!(judge(Some(ReachScope::Own), &facts).unwrap());
}

#[test]
fn scope_own_never_asks_whether_the_node_holds_the_snapshot() {
    let mut facts = Facts::new();
    facts.exists = true;
    assert!(!judge(Some(ReachScope::Own), &facts).unwrap());
    assert!(!facts.reads.borrow().contains(&"exists"));
}

#[test]
fn the_refusal_is_one_fixed_answer_with_no_hash_in_it() {
    assert_eq!(
        ProjectSourceError::PinnedSnapshotNotReachable.to_string(),
        "pinned_snapshot_not_reachable: the pinned snapshot is not reachable from the caller's own authority"
    );
    assert_eq!(
        PINNED_SNAPSHOT_NOT_REACHABLE,
        "pinned_snapshot_not_reachable"
    );
}
