//! `scheduler.next_fires` — a schedule's next several fire times.
//!
//! The times are the planner's own boundaries (`planning::next_fires`): each is
//! the `next_fire_at` `scheduler/explain` would show once the one before it had
//! fired, so lifetime bounds and a disabled schedule apply exactly as there.
//! The answer is shorter than `count` when the schedule has fewer boundaries
//! left. `count` is bounded by the service item's `max_count`; a larger count
//! is refused, naming the limit.
//!
//! The service gate judges the caller's capability scope at the schedule's
//! owner: a scope-own caller reads its own schedules, a scope-any caller every
//! schedule, node-owned ones included.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_scheduler::planning;

/// The most fire times one answer carries, from the signed service item.
const MAX_COUNT_LIMIT: &str = "max_count";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[MAX_COUNT_LIMIT];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schedule_id: String,
    pub count: u64,
}

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let limit = ctx.service_limit(MAX_COUNT_LIMIT)?;
    if req.count > limit {
        return Err(HandlerError::Structured {
            code: "next_fires_count_over_limit".to_owned(),
            status: 400,
            body: json!({
                "code": "next_fires_count_over_limit",
                "error": format!(
                    "asked for {} fire times and the service gives at most {limit} \
                     (its `max_count` limit)",
                    req.count
                ),
                "count": req.count,
                "max_count": limit,
                "retryable": false,
            }),
        });
    }
    let count = usize::try_from(req.count)
        .map_err(|_| typed_refusal("next_fires_count_invalid", 400, "count does not fit"))?;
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

    // The service gate judged the caller's scope at the schedule's owner.
    crate::owner_filter::require_seat_owns(&ctx, &state.engine.trust_store, &spec.execution.owner)?;

    let last_fire = db
        .get_last_fire(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let now = lillux::time::timestamp_millis();
    let fires = planning::next_fires(&spec, last_fire.map(|fire| fire.scheduled_at), now, count);
    Ok(json!({
        "schedule_id": spec.schedule_id,
        "now": now,
        "next_fires": fires,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/next_fires",
    endpoint: "scheduler.next_fires",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use serde_json::Value;

    /// An owner who raises `limits.max_count` must not find the answer cut by
    /// the disclosure cap, so the cap never falls below the limit.
    #[test]
    fn the_disclosure_item_cap_holds_every_count_the_limit_allows() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/scheduling/.ryeos/services/scheduler/next_fires.yaml");
        let item: Value = serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let max_count = item
            .pointer("/limits/max_count")
            .and_then(Value::as_u64)
            .expect("the item declares limits.max_count");
        let max_items = item
            .pointer("/disclosure/max_items")
            .and_then(Value::as_u64)
            .expect("the item declares disclosure.max_items");
        assert!(
            max_items >= max_count,
            "disclosure.max_items {max_items} is below limits.max_count {max_count}"
        );
    }
}
