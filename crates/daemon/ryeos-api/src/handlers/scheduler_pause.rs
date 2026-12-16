//! `scheduler.pause` — disable a schedule without removing it.
//!
//! Who may pause which schedule is judged by the service gate alone: the
//! item names the schedule's owner, and the caller needs the capability at a
//! scope that reaches that owner, the node's identity for a node-owned one.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schedule_id: String,
}

pub async fn handle(
    req: Request,
    _ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let scheduler = crate::api_state::selected_scheduler(state.as_ref())
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let _mutation_guard = scheduler
        .acquire_mutation()
        .await
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let scheduler_db = scheduler.scheduler_db();
    ryeos_scheduler_contract::validate_schedule_id(&req.schedule_id)
        .map_err(|e| HandlerError::BadRequest(format!("{e:#}")))?;
    let spec = scheduler_db
        .get_spec(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    if !spec.enabled {
        super::scheduler_register::verify_schedule_enabled(&scheduler, &spec, false).map_err(
            |e| {
                crate::handler_error::extract_handler_error(&e)
                    .unwrap_or_else(|| HandlerError::Internal(format!("{e:#}")))
            },
        )?;
        return Ok(serde_json::json!({
            "schedule_id": req.schedule_id,
            "enabled": false,
        }));
    }

    let rec = super::scheduler_register::rewrite_schedule_enabled(&scheduler, &spec, false, None)
        .map_err(|e| {
        crate::handler_error::extract_handler_error(&e)
            .unwrap_or_else(|| HandlerError::Internal(format!("{e:#}")))
    })?;
    scheduler_db
        .upsert_spec(&rec)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    // Ping timer loop
    scheduler.notify_reload(Some(req.schedule_id.clone()));

    Ok(serde_json::json!({
        "schedule_id": req.schedule_id,
        "enabled": false,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/pause",
    endpoint: "scheduler.pause",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
