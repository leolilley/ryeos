//! `scheduler.explain` — explain a schedule's current planning state.
//!
//! Ownership check: callers can only explain schedules they own; the
//! configured local operator may also explain node-owned schedules.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_scheduler::planning;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schedule_id: String,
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
    ryeos_scheduler_contract::validate_schedule_id(&req.schedule_id)
        .map_err(|e| HandlerError::BadRequest(format!("{e:#}")))?;

    let spec = db
        .get_spec(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    // The configured local operator may also read node-owned schedules;
    // everyone else only their own. Mutation handlers keep their owner check.
    let sees_node_owned = super::scheduler_list::operator_sees_node_owned(state.as_ref(), &ctx);
    if sees_node_owned
        && super::scheduler_list::visible_to(&spec.execution.authority, &ctx.fingerprint, true)
    {
        // visible
    } else {
        ctx.require_owner(
            &state.engine.trust_store,
            ryeos_app::record_owner::key_owner(&state, spec.execution.principal_id()).as_ref(),
        )?;
    }

    let last_fire = db
        .get_last_fire(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let total_fires = db
        .count_fires(&req.schedule_id, None)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let cursor = db
        .get_cursor(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .filter(|cursor| cursor.spec_hash == spec.spec_hash);
    let now = lillux::time::timestamp_millis();
    let plan = planning::plan_schedule(&spec, last_fire.as_ref(), now);
    let paused_reason = if spec.enabled {
        None
    } else {
        super::scheduler_register::schedule_paused_reason(&scheduler, &spec)
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
    };
    let lifetime_last_boundary = planning::lifetime_horizon(&spec).map(|(last, _)| last);
    let authority = schedule_authority_view(state.as_ref(), &spec.execution);

    let last_fire_json = last_fire.as_ref().map(|f| {
        serde_json::json!({
            "fire_id": f.fire_id,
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
    });

    Ok(serde_json::json!({
        "schedule_id": spec.schedule_id,
        "item_ref": spec.item_ref,
        "ref_bindings": spec.ref_bindings,
        "schedule_type": spec.schedule_type,
        "expression": spec.expression,
        "timezone": spec.timezone,
        "enabled": spec.enabled,
        "registered_at": spec.registered_at,
        "misfire_policy": spec.misfire_policy,
        "overlap_policy": spec.overlap_policy,
        "lateness_grace_secs": spec.lateness_grace_secs,
        "signer_fingerprint": spec.signer_fingerprint,
        "execution": spec.execution,
        "now": now,
        "last_fire": last_fire_json,
        "last_scheduled_at": plan.last_scheduled_at,
        "last_dispatched_at": plan.last_dispatched_at,
        "current_due_at": plan.current_due_at,
        "current_due_within_grace": plan.current_due_within_grace,
        "misfire_horizon_exclusive": plan.misfire_horizon_exclusive,
        "next_fire_at": plan.next_fire_at,
        "cursor_last_scheduled_at": cursor.as_ref().and_then(|c| c.last_scheduled_at),
        "cursor_next_fire_at": cursor.as_ref().and_then(|c| c.next_fire_at),
        "cursor_updated_at": cursor.as_ref().map(|c| c.updated_at),
        "cursor_fresh": cursor.is_some(),
        "decision": plan.decision,
        "decision_reason": plan.decision_reason,
        "total_fires": total_fires,
        "paused_reason": paused_reason,
        "lifetime": {
            "max_fires": spec.execution.max_fires,
            "expires_at": spec.execution.expires_at,
            "last_admitted_boundary": lifetime_last_boundary,
            "exhausted": plan.lifetime_exhausted,
        },
        "limits": spec.execution.limits,
        "authority": authority,
    }))
}

/// Whether the schedule's retained authority would admit a fire now, by the
/// same revalidation every fire runs, read-only.
pub(crate) fn schedule_authority_view(
    state: &AppState,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
) -> Value {
    let mut view = schedule_authority_verdict(state, execution);
    if let Value::Object(fields) = &mut view {
        fields.insert(
            "expires_at".to_owned(),
            authority_expires_at(state, execution).map_or(Value::Null, Value::String),
        );
    }
    view
}

/// The earlier of the pinned principal grant's expiry and the schedule's own
/// `expires_at`: when the schedule stops firing for lifetime reasons. `None`
/// when neither is bounded. A grant that cannot be read contributes nothing
/// (the verdict already reports why).
fn authority_expires_at(
    state: &AppState,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
) -> Option<String> {
    use ryeos_node_runtime::identity::GrantExpiry;
    let grant_secs = match &execution.authority {
        ryeos_scheduler_contract::ScheduleExecutionAuthority::Authenticated {
            principal_id,
            ..
        } => principal_id
            .strip_prefix("fp:")
            .and_then(|fingerprint| {
                ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
                    fingerprint,
                    &state.config.authorized_keys_dir,
                    &state.identity,
                )
                .ok()
                .flatten()
            })
            .and_then(|grant| match grant.expires_at {
                GrantExpiry::At(secs) => Some(secs),
                GrantExpiry::None => None,
            }),
        ryeos_scheduler_contract::ScheduleExecutionAuthority::Node { .. } => None,
    };
    let schedule_secs = execution
        .expires_at
        .as_deref()
        .and_then(lillux::time::unix_secs_from_iso8601);
    [grant_secs, schedule_secs]
        .into_iter()
        .flatten()
        .min()
        .map(lillux::time::iso8601_from_unix_secs)
}

fn schedule_authority_verdict(
    state: &AppState,
    execution: &ryeos_scheduler_contract::ScheduleExecution,
) -> Value {
    match ryeos_app::scheduled_execution_authority::revalidate_scheduled_execution(state, execution)
    {
        Ok(_) => serde_json::json!({"valid": true, "refusal": null}),
        Err(error) => match ryeos_scheduler_contract::ScheduledAuthorityRefusal::find(&error) {
            Some(refusal) => serde_json::json!({
                "valid": false,
                "refusal": refusal.kind,
                "outcome": refusal.kind.fire_outcome(),
                "detail": refusal.detail,
            }),
            // Not a typed refusal: the grants could not be read or verified.
            None => serde_json::json!({
                "valid": false,
                "refusal": null,
                "error": format!("{error:#}"),
            }),
        },
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/explain",
    endpoint: "scheduler.explain",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
