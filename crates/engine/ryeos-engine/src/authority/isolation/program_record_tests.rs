use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use super::*;

/// A record in memory with the same keyed-insert rule the runtime store has.
#[derive(Debug, Default)]
struct MemoryRecord {
    digests: Mutex<BTreeMap<String, String>>,
    unreadable: bool,
}

impl ProgramRecord for MemoryRecord {
    fn record_or_compare(
        &self,
        path: &str,
        digest: &str,
    ) -> Result<ProgramRecordState, ProgramRecordUnavailable> {
        if self.unreadable {
            return Err(ProgramRecordUnavailable {
                detail: "runtime store: database is locked".to_owned(),
            });
        }
        let mut digests = self.digests.lock().unwrap();
        match digests.get(path) {
            None => {
                digests.insert(path.to_owned(), digest.to_owned());
                Ok(ProgramRecordState::Recorded)
            }
            Some(held) if held == digest => Ok(ProgramRecordState::Unchanged),
            Some(held) => Ok(ProgramRecordState::Changed {
                recorded_digest: held.clone(),
            }),
        }
    }

    fn supersede(
        &self,
        path: &str,
        replaced_digest: &str,
        digest: &str,
    ) -> Result<(), ProgramRecordUnavailable> {
        let mut digests = self.digests.lock().unwrap();
        if digests
            .get(path)
            .is_some_and(|held| held == replaced_digest)
        {
            digests.insert(path.to_owned(), digest.to_owned());
        }
        Ok(())
    }
}

const PATH: &str = "/opt/tools/interpreter";

fn check(
    record: &MemoryRecord,
    on_change: IsolationProgramChange,
    digest: &str,
) -> Result<(), EngineError> {
    check_program(record, on_change, Path::new(PATH), digest)
}

#[test]
fn the_first_launch_records_and_the_second_runs() {
    let record = MemoryRecord::default();
    check(&record, IsolationProgramChange::Refuse, "aa").unwrap();
    assert_eq!(record.digests.lock().unwrap().get(PATH).unwrap(), "aa");
    check(&record, IsolationProgramChange::Refuse, "aa").unwrap();
}

#[test]
fn a_changed_program_is_refused_naming_the_path_and_both_digests() {
    let record = MemoryRecord::default();
    check(&record, IsolationProgramChange::Refuse, "aa").unwrap();
    let error = check(&record, IsolationProgramChange::Refuse, "bb").unwrap_err();
    match error {
        EngineError::ProgramChanged {
            path,
            recorded_digest,
            found_digest,
        } => {
            assert_eq!(path, PATH);
            assert_eq!(recorded_digest, "aa");
            assert_eq!(found_digest, "bb");
        }
        other => panic!("{other:?}"),
    }
    // The refusal changed nothing: the old bytes still run.
    assert_eq!(record.digests.lock().unwrap().get(PATH).unwrap(), "aa");
    check(&record, IsolationProgramChange::Refuse, "aa").unwrap();
}

#[test]
fn a_changed_program_runs_and_supersedes_the_record_when_the_policy_says_so() {
    let record = MemoryRecord::default();
    check(&record, IsolationProgramChange::RecordAndRun, "aa").unwrap();
    check(&record, IsolationProgramChange::RecordAndRun, "bb").unwrap();
    assert_eq!(record.digests.lock().unwrap().get(PATH).unwrap(), "bb");
    assert!(matches!(
        check(&record, IsolationProgramChange::Refuse, "aa"),
        Err(EngineError::ProgramChanged { .. })
    ));
}

#[test]
fn the_policy_value_alone_changes_the_answer() {
    let record = MemoryRecord::default();
    check(&record, IsolationProgramChange::Refuse, "aa").unwrap();
    assert!(check(&record, IsolationProgramChange::Refuse, "bb").is_err());
    assert!(check(&record, IsolationProgramChange::RecordAndRun, "bb").is_ok());
}

#[test]
fn a_store_that_cannot_be_read_is_never_no_record() {
    let record = MemoryRecord {
        unreadable: true,
        ..MemoryRecord::default()
    };
    for on_change in [
        IsolationProgramChange::Refuse,
        IsolationProgramChange::RecordAndRun,
    ] {
        match check(&record, on_change, "aa").unwrap_err() {
            EngineError::ProgramRecordUnavailable { detail } => {
                assert!(detail.contains("database is locked"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(record.digests.lock().unwrap().is_empty());
}

#[test]
fn two_first_launches_of_one_path_leave_one_digest_and_the_other_is_compared() {
    let record = std::sync::Arc::new(MemoryRecord::default());
    let results = (0..2)
        .map(|index| {
            let record = record.clone();
            std::thread::spawn(move || {
                check(
                    &record,
                    IsolationProgramChange::Refuse,
                    if index == 0 { "aa" } else { "bb" },
                )
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .any(|result| matches!(result, Err(EngineError::ProgramChanged { .. })))
    );
}
