//! `threads.get` — fetch one thread row plus result, artifacts, and facets.
//!
//! Ownership check: callers can only access their own threads.
//! Returns 404 (not 403) for a thread that is not the caller's and for one
//! that does not exist alike, so existence does not leak.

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

    match thread {
        Some(view) => {
            ctx.require_owner(
                &state.engine.trust_store,
                ryeos_app::record_owner::thread_owner(
                    &state,
                    &view.thread.chain_root_id,
                    &view.thread.thread_id,
                )?
                .as_ref(),
            )?;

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
            serde_json::to_value(serde_json::json!({
                "thread": view,
                "edit_counts": edit_counts,
                "edit_counts_unavailable": edit_counts_unavailable,
                "result": result,
                "result_digest": result_digest,
                "artifacts": artifacts,
                "facets": facets_map,
            }))
            .map_err(|e| HandlerError::Internal(e.to_string()))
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
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
