//! `scheduler.show_fires` — fire history for a schedule.
//!
//! Ownership check: callers can only view fires for
//! schedules they own.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

fn default_limit() -> usize {
    50
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schedule_id: String,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub status: Option<String>,
}

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let scheduler = crate::api_state::selected_scheduler(state.as_ref())
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let _read_guard = scheduler
        .acquire_read()
        .await
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let db = scheduler.scheduler_db();
    let spec = db
        .get_spec(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    ctx.require_owner(
        &state.engine.trust_store,
        ryeos_app::record_owner::key_owner(&state, spec.execution.principal_id()).as_ref(),
    )?;

    let limit = req.limit.clamp(1, 500);
    let (fires, total) = db
        .list_fires(&req.schedule_id, req.status.as_deref(), limit)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    let fire_entries: Vec<Value> = fires
        .iter()
        .map(|f| {
            serde_json::json!({
                "fire_id": f.fire_id,
                "schedule_id": f.schedule_id,
                "scheduled_at": f.scheduled_at,
                "reserved_at": f.reserved_at,
                "dispatched_at": f.dispatched_at,
                "completed_at": f.completed_at,
                "thread_id": f.thread_id,
                "status": f.status,
                "trigger_reason": f.trigger_reason,
                "outcome": f.outcome,
                "signer_fingerprint": f.signer_fingerprint,
                "schedule_spec_hash": f.schedule_spec_hash,
                "project_authority": f.project_authority,
                "admitted_capsule_hash": f.admitted_capsule_hash,
            })
        })
        .collect();

    Ok(serde_json::json!({
        "schedule_id": req.schedule_id,
        "fires": fire_entries,
        "total": total,
        "returned": fire_entries.len(),
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/show_fires",
    endpoint: "scheduler.show_fires",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
