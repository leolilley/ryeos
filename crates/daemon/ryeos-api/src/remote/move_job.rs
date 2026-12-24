//! The sync job a move of one project between this node's copy and a peer's
//! leaves behind, so the last move and how it ended can be read back.
//!
//! A push, a pull of a project head and an AI-content sync each write one job,
//! named by the configured remote, carrying the project's name in its
//! `operation` as `project_name` (the key the head reconcile already uses).
//! The job is created before the move starts and finished by its outcome; a
//! failed one keeps the refusal's own typed code in its result, never a parse
//! of its text. Nothing else retries these jobs: a move is repeated by asking
//! for it again.

use std::sync::Arc;

use anyhow::Result;
use ryeos_app::state::AppState;
use ryeos_state::project_identity::ProjectName;
use ryeos_state::{
    FinishSyncJobAttempt, NewSyncJob, NewSyncJobAttempt, SyncJobAttemptState, SyncJobRecord,
    SyncJobState, SyncJobUpdate,
};
use serde_json::{Value, json};

pub(crate) const PUSH: &str = "remote_project_push";
pub(crate) const PULL: &str = "remote_project_pull";
pub(crate) const SYNC_AI: &str = "remote_project_ai_sync";

/// Every operation type that moves one project between two copies: the
/// three above and the head reconcile.
const MOVE_TYPES: [&str; 4] = [
    PUSH,
    PULL,
    SYNC_AI,
    crate::handlers::remote_reconcile_project_head::OPERATION_TYPE,
];

/// The most rows one page of the history scan reads.
const PAGE_ROWS: usize = 500;

/// The code a failed move records when its error is not a typed refusal.
const UNTYPED_ERROR_CODE: &str = "internal";

pub(crate) struct MoveJob {
    job_id: String,
    attempt_id: String,
}

/// Record that a move of `project` between this node and the remote named
/// `remote` has started. Refuses the move when the job cannot be written, so a
/// move never runs without leaving its record.
pub(crate) fn begin(
    state: &Arc<AppState>,
    operation_type: &str,
    remote: &str,
    project: &ProjectName,
) -> Result<MoveJob> {
    // The store stamps whole seconds and breaks a tie by job id, so the id
    // starts with the milliseconds it was made at: two moves in one second
    // still read newest first.
    let made_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let job_id = format!("{made_at:016}:{operation_type}:{}", uuid::Uuid::new_v4());
    let attempt_id = format!("{job_id}:attempt");
    state.state_store.with_state_db(|db| {
        db.create_sync_job(&NewSyncJob {
            job_id: job_id.clone(),
            operation_type: operation_type.to_owned(),
            operation: json!({
                "schema": 1,
                "operation_type": operation_type,
                "remote": remote,
                "project_name": project,
            }),
            peer: Some(remote.to_owned()),
            roots: Vec::new(),
            heads: Vec::new(),
            max_attempts: 1,
        })?;
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: attempt_id.clone(),
            job_id: job_id.clone(),
            worker_id: Some(operation_type.to_owned()),
            phase: "moving".to_owned(),
        })?;
        db.update_sync_job(
            &job_id,
            &SyncJobUpdate {
                state: SyncJobState::Running,
                phase: "moving".to_owned(),
                roots: None,
                heads: None,
                uploaded_hashes: Vec::new(),
                fetched_hashes: Vec::new(),
                last_error: None,
                result: None,
            },
        )?;
        Ok(())
    })?;
    Ok(MoveJob { job_id, attempt_id })
}

/// The typed code of a refusal, or `internal` for any other error.
pub(crate) fn error_code(error: &anyhow::Error) -> String {
    use ryeos_app::handler_error::HandlerError;
    match ryeos_app::handler_error::extract_handler_error(error) {
        Some(HandlerError::Structured { code, .. }) => code,
        Some(HandlerError::NotFound) => "not_found".to_owned(),
        Some(HandlerError::Forbidden(_)) => "forbidden".to_owned(),
        Some(HandlerError::BadRequest(_)) => "bad_request".to_owned(),
        Some(HandlerError::Conflict(_)) => "conflict".to_owned(),
        Some(HandlerError::Internal(_)) | None => UNTYPED_ERROR_CODE.to_owned(),
    }
}

/// The result a failed job keeps: the error's code, beside the text kept in
/// `last_error`.
pub(crate) fn failure_result(error: &anyhow::Error) -> Value {
    json!({ "error_code": error_code(error) })
}

/// `result` with the failure's typed `error_code` set: for a writer whose
/// result already carries its own progress, so the code sits beside it. An
/// `error_code` the result already holds is kept.
pub(crate) fn with_error_code(result: Option<Value>, code: &str) -> Value {
    let mut object = match result {
        Some(Value::Object(object)) => object,
        Some(other) => serde_json::Map::from_iter([("detail".to_owned(), other)]),
        None => serde_json::Map::new(),
    };
    object
        .entry("error_code")
        .or_insert_with(|| Value::String(code.to_owned()));
    Value::Object(object)
}

/// Finish the job with the move's outcome. A ledger fault here is logged and
/// does not replace the move's own answer: the job then stays `running`, which
/// is what is true of it.
pub(crate) fn finish(state: &Arc<AppState>, job: &MoveJob, outcome: &Result<Value>) {
    let (job_state, attempt_state, phase, error, result) = match outcome {
        Ok(_) => (
            SyncJobState::Completed,
            SyncJobAttemptState::Completed,
            "completed",
            None,
            None,
        ),
        Err(error) => (
            SyncJobState::Failed,
            SyncJobAttemptState::Failed,
            "failed",
            Some(format!("{error:#}")),
            Some(failure_result(error)),
        ),
    };
    let written = state.state_store.with_state_db(|db| {
        db.finish_sync_job_attempt_and_update_job(
            &job.attempt_id,
            &FinishSyncJobAttempt {
                state: attempt_state,
                phase: phase.to_owned(),
                error: error.clone(),
                result: result.clone(),
            },
            &job.job_id,
            &SyncJobUpdate {
                state: job_state,
                phase: phase.to_owned(),
                roots: None,
                heads: None,
                uploaded_hashes: Vec::new(),
                fetched_hashes: Vec::new(),
                last_error: error,
                result,
            },
        )
    });
    if let Err(fault) = written {
        tracing::warn!(job_id = %job.job_id, error = %format!("{fault:#}"), "could not finish a project move's sync job");
    }
}

/// Which moves a read wants: those with this peer, of this project, in this
/// state; a field left out admits every job.
pub(crate) struct MoveFilter {
    pub(crate) peer: Option<String>,
    pub(crate) project: Option<ProjectName>,
    pub(crate) state: Option<SyncJobState>,
}

impl MoveFilter {
    fn admits(&self, job: &SyncJobRecord) -> bool {
        self.peer
            .as_deref()
            .is_none_or(|peer| job.peer.as_deref() == Some(peer))
            && self.state.is_none_or(|wanted| job.state == wanted)
            && self.project.as_ref().is_none_or(|project| {
                job.operation.get("project_name").and_then(Value::as_str) == Some(project.as_str())
            })
    }
}

/// The newest `limit` moves of a project between this node and its peers that
/// pass `filter`, newest first. Every kind of move is read through its
/// operation type's index and the four are merged by creation time.
pub(crate) fn recent_moves(
    state: &Arc<AppState>,
    filter: &MoveFilter,
    limit: usize,
) -> Result<Vec<SyncJobRecord>> {
    let mut found = Vec::new();
    for operation_type in MOVE_TYPES {
        let mut before: Option<(String, String)> = None;
        let mut taken = 0;
        loop {
            let page = state.state_store.with_state_db(|db| {
                db.list_sync_jobs_by_operation_type_before(
                    operation_type,
                    before
                        .as_ref()
                        .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                    PAGE_ROWS,
                )
            })?;
            let exhausted = page.len() < PAGE_ROWS;
            if let Some(last) = page.last() {
                before = Some((last.created_at.clone(), last.job_id.clone()));
            }
            for job in page {
                if filter.admits(&job) {
                    found.push(job);
                    taken += 1;
                }
            }
            if taken >= limit || exhausted {
                break;
            }
        }
    }
    found.sort_by(|a, b| {
        (b.created_at.as_str(), b.job_id.as_str()).cmp(&(a.created_at.as_str(), a.job_id.as_str()))
    });
    found.truncate(limit);
    Ok(found)
}

#[cfg(test)]
#[path = "move_job_tests.rs"]
mod tests;
