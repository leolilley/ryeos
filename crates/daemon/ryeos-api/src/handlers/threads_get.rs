//! `threads.get` — fetch one thread row plus result, artifacts, and facets.
//!
//! The service gate judges the caller's scope at the thread's owner before
//! this handler runs. A thread outside that scope answers 404 (not 403),
//! exactly as one that does not exist, so existence does not leak.
//!
//! A request that names `include: ["inspect"]` also gets the thread's
//! inspection (`thread_inspection`) under `inspect`. Without it the answer is
//! the plain read, field for field. A call that arrived from another site
//! reads no inspection.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    /// Optional parts of the answer. A value this does not name is refused.
    #[serde(default)]
    pub include: Vec<Include>,
    /// Most recent events the inspection carries; clamped to the node
    /// policy's `max_event_limit`. Only with `include: ["inspect"]`.
    #[serde(default)]
    pub event_limit: Option<usize>,
}

#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Include {
    Inspect,
}

/// The inspection of the thread, read against its signed subject.
fn inspection(
    req: &Request,
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<Value, HandlerError> {
    if ctx.authenticated_origin_site_id.is_some() {
        return Err(HandlerError::NotFound);
    }
    let signed = ryeos_app::seat_authority::load_thread_subjects(state, &[&req.thread_id])?
        .pop()
        .flatten()
        .ok_or(HandlerError::NotFound)?;
    crate::thread_inspection::inspect(state, &signed, req.event_limit.unwrap_or(100)).map_err(
        |error| match error.downcast::<HandlerError>() {
            Ok(handler) => handler,
            Err(error) => HandlerError::Internal(format!("{error:#}")),
        },
    )
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let thread = state
        .threads
        .get_thread_view(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    if req.event_limit.is_some() && !req.include.contains(&Include::Inspect) {
        return Err(HandlerError::BadRequest(
            "event_limit is read only with include: [\"inspect\"]".to_string(),
        ));
    }
    match thread {
        Some(view) => {
            crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &view.thread.thread_id)?;

            let facets = state
                .state_store
                .get_facets(&req.thread_id)
                .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
            let facets_map: std::collections::HashMap<&str, &str> = facets
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let result = state
                .threads
                .get_thread_result(&req.thread_id)
                .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
            let artifacts = state
                .threads
                .list_thread_artifacts(&req.thread_id)
                .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

            // The body travels by `threads/result`; a thread read names it
            // by digest so a peer can bind to exactly the body it fetches.
            let result_digest = result
                .as_ref()
                .and_then(|record| record.result.as_ref())
                .map(ryeos_state::objects::canonical_value_digest)
                .transpose()
                .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
            // Counted from the thread's start and result project snapshots at
            // read, never stored. When there is nothing to count, `edit_counts`
            // is null and `edit_counts_unavailable` says why; a snapshot that
            // can no longer be read is logged and reads `snapshot_unavailable`.
            let (edit_counts, edit_counts_unavailable) =
                match state.acquire_cas_read().and_then(|cas_read| {
                    ryeos_app::edit_counts::edit_counts_for_thread(
                        cas_read.cas(),
                        view.thread.project_authority.as_ref(),
                        &view.thread.status,
                        view.thread.result_project_snapshot_hash.as_deref(),
                    )
                }) {
                    Ok(Ok(counts)) => (Some(counts), None),
                    Ok(Err(why)) => (None, Some(why.code())),
                    Err(error) => {
                        tracing::warn!(
                            thread_id = %req.thread_id,
                            error = %format!("{error:#}"),
                            "edit counts unavailable"
                        );
                        (
                            None,
                            Some(
                                ryeos_app::edit_counts::EditCountsUnavailable::SnapshotUnavailable
                                    .code(),
                            ),
                        )
                    }
                };
            let inspect = if req.include.contains(&Include::Inspect) {
                Some(inspection(&req, &ctx, &state)?)
            } else {
                None
            };
            let mut answer = serde_json::json!({
                "thread": view,
                "edit_counts": edit_counts,
                "edit_counts_unavailable": edit_counts_unavailable,
                "result": result,
                "result_digest": result_digest,
                "artifacts": artifacts,
                "facets": facets_map,
            });
            if let Some(inspect) = inspect {
                answer["inspect"] = inspect;
            }
            Ok(answer)
        }
        // A thread that does not exist and one that is not the caller's are
        // one answer, so a thread id's existence is not readable by a key that
        // does not own it.
        None => Err(HandlerError::NotFound),
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/get",
    endpoint: "threads.get",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
