use super::{ProgramRecordOutcome, validate_current};
use crate::runtime_db::test_native::TestRuntime;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PATH: &str = "/usr/bin/tool";

#[test]
fn the_first_launch_records_and_a_second_with_the_same_bytes_is_unchanged() {
    let db = TestRuntime::open_temporary();
    assert_eq!(
        db.program_record_or_compare(PATH, A, 10).unwrap(),
        ProgramRecordOutcome::Recorded
    );
    assert_eq!(
        db.program_record_or_compare(PATH, A, 20).unwrap(),
        ProgramRecordOutcome::Unchanged
    );
    let rows = db.program_records(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].path.as_str(), rows[0].digest.as_str()), (PATH, A));
    assert_eq!(rows[0].recorded_at_ms, 10);
}

#[test]
fn changed_bytes_are_reported_with_the_recorded_digest_and_do_not_replace_it() {
    let db = TestRuntime::open_temporary();
    db.program_record_or_compare(PATH, A, 10).unwrap();
    assert_eq!(
        db.program_record_or_compare(PATH, B, 20).unwrap(),
        ProgramRecordOutcome::Changed {
            recorded_digest: A.to_owned()
        }
    );
    assert_eq!(db.program_records(10).unwrap().len(), 1);
}

#[test]
fn a_superseded_record_is_closed_and_the_new_digest_opens_in_its_place() {
    let db = TestRuntime::open_temporary();
    db.program_record_or_compare(PATH, A, 10).unwrap();
    db.program_record_supersede(PATH, A, B, 30).unwrap();
    assert_eq!(
        db.program_record_or_compare(PATH, B, 40).unwrap(),
        ProgramRecordOutcome::Unchanged
    );
    let rows = db.program_records(10).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].digest.as_str(), rows[0].superseded_at_ms),
        (B, None)
    );
    assert_eq!(
        (rows[1].digest.as_str(), rows[1].superseded_at_ms),
        (A, Some(30))
    );
    // The program may return to the first bytes: a new row, not a clash.
    db.program_record_supersede(PATH, B, A, 50).unwrap();
    assert_eq!(db.program_records(10).unwrap().len(), 3);
}

#[test]
fn a_supersede_of_a_digest_the_record_no_longer_holds_changes_nothing() {
    let db = TestRuntime::open_temporary();
    db.program_record_or_compare(PATH, A, 10).unwrap();
    db.program_record_supersede(PATH, B, A, 30).unwrap();
    assert_eq!(db.program_records(10).unwrap().len(), 1);
}

#[test]
fn a_corrupt_digest_stops_the_store_from_validating() {
    let db = TestRuntime::open_temporary();
    db.program_record_or_compare(PATH, A, 10).unwrap();
    db.with_sql_for_test(|conn| {
        validate_current(conn)?;
        conn.execute(
            "UPDATE isolation_program_record SET digest=?1",
            ["ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"],
        )?;
        let error = validate_current(conn).unwrap_err();
        assert!(format!("{error}").contains("lower-case hex"), "{error}");
        Ok(())
    })
    .unwrap();
}

#[test]
fn an_execution_history_reset_restarts_the_record() {
    let db = TestRuntime::open_temporary();
    db.program_record_or_compare(PATH, A, 10).unwrap();
    assert_eq!(
        db.program_record_or_compare(PATH, B, 20).unwrap(),
        ProgramRecordOutcome::Changed {
            recorded_digest: A.to_owned()
        }
    );
    let preview = db.fixture_discard_all_thread_history(true).unwrap();
    assert_eq!(preview.isolation_program_records, 1);
    let removed = db.fixture_discard_all_thread_history(false).unwrap();
    assert_eq!(removed.isolation_program_records, 1);
    assert!(db.program_records(10).unwrap().is_empty());
    assert_eq!(
        db.program_record_or_compare(PATH, B, 30).unwrap(),
        ProgramRecordOutcome::Recorded
    );
}
