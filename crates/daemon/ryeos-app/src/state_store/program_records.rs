//! The node's record of the programs it has launched, over the runtime
//! store, as the isolation runtime asks it.
use super::*;

use runtime_db::isolation_program_record::{ProgramRecordOutcome, ProgramRecordRow};
use ryeos_engine::isolation::{ProgramRecord, ProgramRecordState, ProgramRecordUnavailable};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

impl StateStore {
    /// The programs the node has launched, for the doctor.
    pub fn program_records(&self, limit: usize) -> Result<Vec<ProgramRecordRow>> {
        self.lock()?.runtime_db.program_records(limit)
    }
}

/// The isolation runtime's view of the record: one handle on the state store.
#[derive(Debug)]
pub struct StoreProgramRecord {
    store: Arc<StateStore>,
}

impl StoreProgramRecord {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self { store }
    }
}

fn unavailable(error: anyhow::Error) -> ProgramRecordUnavailable {
    ProgramRecordUnavailable {
        detail: format!("{error:#}"),
    }
}

impl ProgramRecord for StoreProgramRecord {
    fn record_or_compare(
        &self,
        path: &str,
        digest: &str,
    ) -> Result<ProgramRecordState, ProgramRecordUnavailable> {
        let guard = self.store.lock().map_err(unavailable)?;
        guard
            .runtime_db
            .program_record_or_compare(path, digest, now_ms())
            .map(|outcome| match outcome {
                ProgramRecordOutcome::Recorded => ProgramRecordState::Recorded,
                ProgramRecordOutcome::Unchanged => ProgramRecordState::Unchanged,
                ProgramRecordOutcome::Changed { recorded_digest } => {
                    ProgramRecordState::Changed { recorded_digest }
                }
            })
            .map_err(unavailable)
    }

    fn supersede(
        &self,
        path: &str,
        replaced_digest: &str,
        digest: &str,
    ) -> Result<(), ProgramRecordUnavailable> {
        let guard = self.store.lock().map_err(unavailable)?;
        guard
            .runtime_db
            .program_record_supersede(path, replaced_digest, digest, now_ms())
            .map_err(unavailable)
    }
}
