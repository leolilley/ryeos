//! `scheduler.list` — list registered schedules.
//!
//! Supports owner filtering: verified callers see only their schedules, and
//! anonymous/unverified callers see none.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_scheduler::planning;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub enabled_only: bool,
    #[serde(default)]
    pub schedule_type: Option<String>,
}

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let Some(filter_requester) = ctx.is_present().then_some(ctx.fingerprint.as_str()) else {
        // Unverified callers own nothing, so the list is always empty. Say so
        // explicitly — an empty `schedules` here is NOT "nothing is scheduled".
        return Ok(serde_json::json!({
            "schedules": [],
            "identity_filtered": false,
            "anonymous": true,
            "note": "request was not identity-verified; scheduler.list only returns \
                     schedules owned by the calling principal, so an unverified call \
                     always returns []. This does NOT mean nothing is scheduled — sign \
                     the request with the owning key.",
        }));
    };

    let scheduler = crate::api_state::selected_scheduler(state.as_ref())?;
    let _read_guard = scheduler.acquire_read().await?;
    let db = scheduler.scheduler_db();
    let sees_node_owned = operator_sees_node_owned(state.as_ref(), &ctx);
    // A schedule is listed to every key of the identity that owns it.
    let identity = ctx.acting_identity(&state.engine.trust_store);
    let mut specs = db.list_specs_filtered(req.enabled_only, req.schedule_type.as_deref(), None)?;
    specs.retain(|spec| visible_to(&spec.execution, identity.as_ref(), sees_node_owned));

    // Batch-load last fires to avoid N+1 queries
    let schedule_ids: Vec<String> = specs.iter().map(|s| s.schedule_id.clone()).collect();
    let last_fires = db.get_last_fires_batch(&schedule_ids)?;
    let cursors = db.get_cursors_batch(&schedule_ids)?;

    // Batch-load fire counts
    let fire_counts = load_fire_counts(&schedule_ids, |id| db.count_fires(id, None))?;

    let now = lillux::time::timestamp_millis();
    let schedules: Vec<Value> = specs
        .iter()
        .map(|spec| {
            let last_fire = last_fires.get(&spec.schedule_id);
            let cursor = cursors
                .get(&spec.schedule_id)
                .filter(|cursor| cursor.spec_hash == spec.spec_hash);
            let plan = planning::plan_schedule(spec, last_fire, now);
            let total_fires = fire_counts.get(&spec.schedule_id).copied().unwrap_or(0);
            serde_json::json!({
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
                "last_scheduled_at": plan.last_scheduled_at,
                "last_reserved_at": last_fire.map(|f| f.reserved_at),
                "last_dispatched_at": last_fire.and_then(|f| f.dispatched_at),
                "last_fire_status": last_fire.map(|f| f.status.clone()),
                "last_fire_reason": last_fire.map(|f| f.trigger_reason.clone()),
                "last_fire_outcome": last_fire.and_then(|f| f.outcome.clone()),
                "current_due_at": plan.current_due_at,
                "current_due_within_grace": plan.current_due_within_grace,
                "misfire_horizon_exclusive": plan.misfire_horizon_exclusive,
                "next_fire_at": plan.next_fire_at,
                "cursor_last_scheduled_at": cursor.and_then(|c| c.last_scheduled_at),
                "cursor_next_fire_at": cursor.and_then(|c| c.next_fire_at),
                "cursor_updated_at": cursor.map(|c| c.updated_at),
                "cursor_fresh": cursor.is_some(),
                "decision": plan.decision,
                "decision_reason": plan.decision_reason,
                "lifetime_exhausted": plan.lifetime_exhausted,
                "total_fires": total_fires,
            })
        })
        .collect();

    // Always report the filtering identity so an empty result is legible:
    // schedules are owned per-principal (a node-owned schedule belongs to
    // whatever principal its signed `execution.authority` names), and the
    // list is scoped to the caller. Without this, an empty list reads as
    // "nothing scheduled" when it really means "nothing owned by you".
    let mut response = serde_json::json!({
        "schedules": schedules,
        "identity_filtered": true,
        "node_owned_included": sees_node_owned,
        "your_fingerprint": filter_requester,
    });
    if response["schedules"]
        .as_array()
        .is_some_and(|a| a.is_empty())
    {
        response["note"] = serde_json::Value::String(format!(
            "no schedules owned by your fingerprint ({filter_requester}); results are \
             scoped to the calling principal. An empty list does NOT mean nothing is \
             scheduled — node-owned schedules belong to whatever principal their signed \
             execution block names. Query as that principal to see them."
        ));
    }
    Ok(response)
}

/// The configured local operator may read node-owned schedules (read-only:
/// every mutating handler keeps its own owner check).
pub(super) fn operator_sees_node_owned(
    state: &AppState,
    ctx: &crate::handler_context::HandlerContext,
) -> bool {
    ryeos_app::operator_authority::require_local_configured_operator(state, ctx).is_ok()
}

/// Whether a schedule is visible to a caller acting for `requester`: its
/// owner, or, when `sees_node_owned`, any caller for a node-owned schedule.
pub(super) fn visible_to(
    execution: &ryeos_scheduler_contract::ScheduleExecution,
    requester: Option<&ryeos_state::principal_id::PrincipalId>,
    sees_node_owned: bool,
) -> bool {
    requester == Some(&execution.owner)
        || (sees_node_owned
            && matches!(
                execution.authority,
                ryeos_scheduler_contract::ScheduleExecutionAuthority::Node { .. }
            ))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/list",
    endpoint: "scheduler.list",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

/// A failed count read fails the listing: a missing count must never be
/// reported as zero fires or silently dropped from the response.
fn load_fire_counts(
    schedule_ids: &[String],
    count: impl Fn(&str) -> Result<usize>,
) -> Result<std::collections::HashMap<String, usize>> {
    schedule_ids
        .iter()
        .map(|id| count(id).map(|total| (id.clone(), total)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(byte: &str) -> ryeos_state::principal_id::PrincipalId {
        format!("pid:v1:{}", byte.repeat(32)).parse().unwrap()
    }

    fn node_owned() -> ryeos_scheduler_contract::ScheduleExecution {
        ryeos_scheduler_contract::ScheduleExecution {
            authority: ryeos_scheduler_contract::ScheduleExecutionAuthority::Node {
                principal_id: format!("fp:{}", "11".repeat(32)),
                effective_origin_site_id: "site:local".to_owned(),
            },
            owner: identity("aa"),
            capabilities: vec!["ryeos.execute.tool.test/job".to_owned()],
            policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            limits: None,
            max_fires: None,
            expires_at: None,
            sealed_project: None,
        }
    }

    #[test]
    fn a_schedule_is_visible_to_its_owner_and_node_owned_ones_to_the_operator() {
        let execution = node_owned();
        assert!(visible_to(&execution, Some(&identity("bb")), true));
        assert!(!visible_to(&execution, Some(&identity("bb")), false));
        assert!(!visible_to(&execution, None, false));
        assert!(visible_to(&execution, Some(&identity("aa")), false));
    }

    #[test]
    fn fire_counts_are_loaded_for_every_schedule() {
        let ids = vec!["one".to_string(), "two".to_string()];
        let counts = load_fire_counts(&ids, |id| Ok(id.len())).unwrap();
        assert_eq!(counts["one"], 3);
        assert_eq!(counts["two"], 3);
    }

    #[test]
    fn failed_fire_count_read_is_not_returned_as_zero_or_partial_success() {
        let ids = vec!["one".to_string(), "two".to_string()];
        let result = load_fire_counts(&ids, |id| {
            if id == "two" {
                anyhow::bail!("count unavailable")
            }
            Ok(1)
        });
        assert!(result.is_err());
    }
}
