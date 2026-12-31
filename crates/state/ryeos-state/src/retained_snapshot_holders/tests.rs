use super::*;
use crate::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
    PinnedTerminalPublication, ThreadSnapshotBuilder,
};
use crate::projection::project_thread_snapshot;

fn pinned(realization: PinnedProjectRealization) -> ExecutionProjectAuthority {
    ExecutionProjectAuthority::pinned(
        "local:/work/project".to_string(),
        Some(std::path::PathBuf::from("/work/project")),
        "a".repeat(64),
        realization,
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap()
}

fn project(
    db: &crate::test_support::TestProjection,
    thread_id: &str,
    authority: ExecutionProjectAuthority,
    owner: Option<&str>,
) {
    project_with_result(db, thread_id, authority, owner, true);
}

fn project_with_result(
    db: &crate::test_support::TestProjection,
    thread_id: &str,
    authority: ExecutionProjectAuthority,
    owner: Option<&str>,
    has_result: bool,
) {
    let builder = ThreadSnapshotBuilder::new(
        thread_id,
        "T-root",
        "directive",
        "system/test",
        "directive-runtime",
    )
    .project_authority(authority)
    .project_root(Some(std::path::PathBuf::from("/work/project")))
    .base_project_snapshot_hash("a".repeat(64));
    let snapshot = if has_result {
        builder.result_project_snapshot_hash("b".repeat(64)).build()
    } else {
        builder.build()
    };
    project_thread_snapshot(db, &snapshot, "T-root").unwrap();
    db.with_sql(|connection| {
        connection.execute(
            "UPDATE threads SET owner = ?1 WHERE thread_id = ?2",
            rusqlite::params![owner, thread_id],
        )?;
        Ok(())
    })
    .unwrap();
}

fn retain() -> PinnedProjectRealization {
    PinnedProjectRealization::Cow {
        terminal_publication: PinnedTerminalPublication::RetainResult,
    }
}

#[test]
fn a_retained_result_run_holds_both_its_base_and_its_result() {
    let db = crate::test_support::TestProjection::open();
    project(&db, "T-kept", pinned(retain()), Some("pid:v1:owner"));
    for hash in ["a".repeat(64), "b".repeat(64)] {
        let holders = retained_snapshot_holders(&db, &hash).unwrap();
        assert_eq!(
            holders,
            vec![RetainedSnapshotHolder {
                thread_id: "T-kept".to_string(),
                owner: Some("pid:v1:owner".to_string()),
            }],
            "{hash}"
        );
    }
}

#[test]
fn a_run_that_discards_or_only_reads_holds_nothing() {
    let db = crate::test_support::TestProjection::open();
    project(
        &db,
        "T-discard",
        pinned(PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::Discard,
        }),
        Some("pid:v1:owner"),
    );
    project(
        &db,
        "T-read",
        pinned(PinnedProjectRealization::ReadOnly),
        Some("pid:v1:owner"),
    );
    for hash in ["a".repeat(64), "b".repeat(64)] {
        assert!(retained_snapshot_holders(&db, &hash).unwrap().is_empty());
    }
}

#[test]
fn a_hash_no_row_names_is_held_by_no_one() {
    let db = crate::test_support::TestProjection::open();
    project(&db, "T-kept", pinned(retain()), Some("pid:v1:owner"));
    assert!(
        retained_snapshot_holders(&db, &"c".repeat(64))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_thread_owned_by_no_identity_has_no_owner() {
    let db = crate::test_support::TestProjection::open();
    project(&db, "T-orphan", pinned(retain()), None);
    let holders = retained_snapshot_holders(&db, &"a".repeat(64)).unwrap();
    assert_eq!(holders.len(), 1);
    assert_eq!(holders[0].owner, None);
}

#[test]
fn a_running_run_holds_its_base_before_it_has_a_result() {
    let db = crate::test_support::TestProjection::open();
    project_with_result(
        &db,
        "T-running",
        pinned(retain()),
        Some("pid:v1:owner"),
        false,
    );
    let base = retained_snapshot_holders(&db, &"a".repeat(64)).unwrap();
    assert_eq!(base.len(), 1);
    assert_eq!(base[0].thread_id, "T-running");
    assert!(
        retained_snapshot_holders(&db, &"b".repeat(64))
            .unwrap()
            .is_empty()
    );
}
