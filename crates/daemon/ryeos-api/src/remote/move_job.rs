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
use ryeos_state::project_identity::{ProjectIdentity, ProjectName};
use ryeos_state::{
    FinishSyncJobAttempt, NewSyncJob, NewSyncJobAttempt, SyncJobAttemptState, SyncJobRecord,
    SyncJobState, SyncJobUpdate,
};
use serde_json::{Value, json};

/// Every kind of move of one project between two copies. `recent_moves` reads
/// exactly these, and `begin` takes only one of them, so a move written here
/// is always one the read sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MoveKind {
    Push,
    Pull,
    SyncAi,
    Reconcile,
}

impl MoveKind {
    pub(crate) const ALL: [MoveKind; 4] = [
        MoveKind::Push,
        MoveKind::Pull,
        MoveKind::SyncAi,
        MoveKind::Reconcile,
    ];

    pub(crate) fn operation_type(self) -> &'static str {
        match self {
            MoveKind::Push => "remote_project_push",
            MoveKind::Pull => "remote_project_pull",
            MoveKind::SyncAi => "remote_project_ai_sync",
            MoveKind::Reconcile => crate::handlers::remote_reconcile_project_head::OPERATION_TYPE,
        }
    }
}

/// The wall clock in milliseconds: what every kind of move stamps as
/// `started_at_ms`, so moves of different kinds in one second still order by
/// when they began.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// When a move began, in milliseconds: its own stamp, or for a job written
/// without one the second the store recorded.
fn started_at_ms(job: &SyncJobRecord) -> u64 {
    job.operation
        .get("started_at_ms")
        .and_then(Value::as_u64)
        .or_else(|| {
            ryeos_state::parse_canonical_timestamp(&job.created_at)
                .ok()
                .and_then(|seconds| u64::try_from(seconds).ok())
                .map(|seconds| seconds.saturating_mul(1000))
        })
        .unwrap_or(0)
}

/// The most rows one page of the history scan reads.
const PAGE_ROWS: usize = 500;

/// The code a failed move records when its error is not a typed refusal.
const UNTYPED_ERROR_CODE: &str = "internal";

/// The identity of the project checked out at `path`, as the node's own
/// registry resolves it: the one registration that lists it. A checkout that
/// is not registered, or not a canonical path, has none, so its moves are
/// reachable only by a caller at scope any. Never read from the request.
pub(crate) fn checkout_identity(
    state: &Arc<AppState>,
    path: &std::path::Path,
) -> Result<Option<ProjectIdentity>> {
    use ryeos_app::live_project_path::{NamedCheckout, read_named_checkout};
    Ok(match read_named_checkout(state, path)? {
        NamedCheckout::Registered { identity, .. } => Some(identity),
        NamedCheckout::Unresolved | NamedCheckout::NotCanonical | NamedCheckout::Unregistered => {
            None
        }
    })
}

pub(crate) struct MoveJob {
    job_id: String,
    attempt_id: String,
}

/// Record that a move of `project` between this node and the remote named
/// `remote` has started, filed under `identity` when the node knows whose
/// project it is. Refuses the move when the job cannot be written, so a
/// move never runs without leaving its record.
pub(crate) fn begin(
    state: &Arc<AppState>,
    kind: MoveKind,
    remote: &str,
    project: &ProjectName,
    identity: Option<&ProjectIdentity>,
) -> Result<MoveJob> {
    let operation_type = kind.operation_type();
    // The store stamps whole seconds and breaks a tie by job id, so the id
    // starts with the milliseconds it was made at: two moves of one kind in
    // one second keep their order in the store's own paging.
    let made_at = now_ms();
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
                "started_at_ms": made_at,
            }),
            peer: Some(remote.to_owned()),
            project_identity: identity.map(ToString::to_string),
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
/// state; a field left out admits every job. A project is matched by the
/// identity the node recorded when the move began, exactly: a job recorded
/// with none is never one project's.
pub(crate) struct MoveFilter {
    pub(crate) peer: Option<String>,
    pub(crate) project: Option<ProjectIdentity>,
    pub(crate) state: Option<SyncJobState>,
}

impl MoveFilter {
    fn admits(&self, job: &SyncJobRecord) -> bool {
        MoveKind::ALL
            .iter()
            .any(|kind| kind.operation_type() == job.operation_type)
            && self
                .peer
                .as_deref()
                .is_none_or(|peer| job.peer.as_deref() == Some(peer))
            && self.state.is_none_or(|wanted| job.state == wanted)
    }
}

/// The newest `limit` moves that pass `filter`, newest first. With a project
/// they are read through the project index and nothing else is scanned;
/// without one each kind of move is read through its operation type's index.
/// Either way the kinds are merged by when each began.
pub(crate) fn recent_moves(
    state: &Arc<AppState>,
    filter: &MoveFilter,
    limit: usize,
) -> Result<Vec<SyncJobRecord>> {
    let mut found = match &filter.project {
        Some(project) => project_moves(state, project, filter, limit)?,
        None => typed_moves(state, filter, limit)?,
    };
    found.sort_by(|a, b| {
        (started_at_ms(b), b.job_id.as_str()).cmp(&(started_at_ms(a), a.job_id.as_str()))
    });
    found.truncate(limit);
    Ok(found)
}

/// The moves of one project, paged newest first by the store's stamp. Paging
/// goes on until the page's last second is older than the `limit`th match's:
/// within a second the begin stamp, not the store's order, decides.
fn project_moves(
    state: &Arc<AppState>,
    project: &ProjectIdentity,
    filter: &MoveFilter,
    limit: usize,
) -> Result<Vec<SyncJobRecord>> {
    let project = project.to_string();
    let mut found: Vec<SyncJobRecord> = Vec::new();
    let mut before: Option<(String, String)> = None;
    loop {
        let page = state.state_store.with_state_db(|db| {
            db.list_sync_jobs_by_project_before(
                &project,
                before
                    .as_ref()
                    .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                PAGE_ROWS,
            )
        })?;
        let exhausted = page.len() < PAGE_ROWS;
        let last_second = page.last().map(|job| job.created_at.clone());
        if let Some(last) = page.last() {
            before = Some((last.created_at.clone(), last.job_id.clone()));
        }
        found.extend(page.into_iter().filter(|job| filter.admits(job)));
        let settled = found
            .get(limit.saturating_sub(1))
            .zip(last_second.as_ref())
            .is_some_and(|(kept, last)| *last < kept.created_at);
        if exhausted || settled {
            return Ok(found);
        }
    }
}

/// The moves with no project named: each kind read through its operation
/// type's index.
fn typed_moves(
    state: &Arc<AppState>,
    filter: &MoveFilter,
    limit: usize,
) -> Result<Vec<SyncJobRecord>> {
    let mut found = Vec::new();
    for kind in MoveKind::ALL {
        let operation_type = kind.operation_type();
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
    Ok(found)
}

#[cfg(test)]
#[path = "move_job_tests.rs"]
mod tests;
