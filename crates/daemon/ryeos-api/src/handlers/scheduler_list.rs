//! `scheduler.list` — list registered schedules.
//!
//! The scope the service gate admitted the caller at decides whose schedules
//! are listed: a scope-own caller sees its own identity's schedules, a
//! named-owners caller those identities', and a scope-any caller every
//! schedule, node-owned ones included. Anonymous or unverified callers see
//! none.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;
use ryeos_scheduler::planning;

use crate::owner_filter::OwnerFilter;

/// The capability the gate judges a listing by.
const CAPABILITY: &str = "ryeos.execute.service.scheduler/list";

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
    proof: &Proof,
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
    // A schedule is listed to every key the caller's scope reaches its
    // owner with, before any count or fire is read for it.
    let scope = OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY);
    let every_owner = scope == OwnerFilter::Every;
    let mut specs = db.list_specs_filtered(req.enabled_only, req.schedule_type.as_deref(), None)?;
    specs.retain(|spec| scope.admits(Some(&spec.execution.owner)));

    // Batch-load last fires to avoid N+1 queries
    let schedule_ids: Vec<String> = specs.iter().map(|s| s.schedule_id.clone()).collect();
    let last_fires = db.get_last_fires_batch(&schedule_ids)?;
    let cursors = db.get_cursors_batch(&schedule_ids)?;

    // Batch-load fire counts
    let fire_counts = load_fire_counts(&schedule_ids, |id| db.count_fires(id, None))?;

    let manual_fires = load_fire_counts(&schedule_ids, |id| db.count_manual_fires(id))?;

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
                "node": spec.execution.authority.node(),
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
                "manual_fires": manual_fires.get(&spec.schedule_id).copied().unwrap_or(0),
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
        "identity_filtered": !every_owner,
        "node_owned_included": every_owner,
        "your_fingerprint": filter_requester,
    });
    if response["schedules"]
        .as_array()
        .is_some_and(|a| a.is_empty())
    {
        response["note"] = serde_json::Value::String(format!(
            "no schedules reached by your fingerprint ({filter_requester}); results are \
             scoped to the owners your grant reaches with this capability. An empty \
             list does NOT mean nothing is scheduled — a node-owned schedule belongs \
             to the node's identity, which only a scope-any grant reaches."
        ));
    }
    Ok(response)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/list",
    endpoint: "scheduler.list",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await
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
