//! `scheduler.explain_fire` — explain one scheduler fire from what was recorded.
//!
//! Read-only: nothing is written and nothing is inferred. Every answer is a
//! recorded value, or the literal `not_recorded`. Ownership fails closed as
//! `scheduler.explain` does: the owner sees their fire, the configured local
//! operator also sees node-owned schedules' fires, and anyone else gets the
//! same refusal whether or not the fire exists.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_scheduler::projection::read_fire_journal_entries;
use ryeos_state::gc::retention::{FireRecord, is_terminal_fire_status};

/// The literal given where no answer is recorded.
const NOT_RECORDED: &str = "not_recorded";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub fire_id: String,
}

/// Split a fire id into its schedule id and scheduled time. The id is
/// accepted only when it is exactly the canonical id of that pair.
fn parse_fire_id(fire_id: &str) -> Result<(String, i64), HandlerError> {
    let malformed = || HandlerError::BadRequest(format!("malformed fire_id: {fire_id}"));
    let (schedule_id, scheduled_at) = fire_id.rsplit_once('@').ok_or_else(malformed)?;
    ryeos_scheduler_contract::validate_schedule_id(schedule_id).map_err(|_| malformed())?;
    // A fire an owner started by hand carries a `manual-` marker before its
    // millisecond; every other id is the plain boundary form.
    let manual = scheduled_at.strip_prefix("manual-");
    let scheduled_at: i64 = manual
        .unwrap_or(scheduled_at)
        .parse()
        .map_err(|_| malformed())?;
    let canonical = if manual.is_some() {
        ryeos_scheduler::types::manual_fire_id(schedule_id, scheduled_at)
    } else {
        ryeos_scheduler::types::fire_id(schedule_id, scheduled_at)
    };
    if scheduled_at < 0 || canonical != fire_id {
        return Err(malformed());
    }
    Ok((schedule_id.to_owned(), scheduled_at))
}

/// How the fire came about, read from its recorded `trigger_reason`. A reason
/// this does not name answers `not_recorded`.
fn path_class(trigger_reason: &str) -> &'static str {
    match trigger_reason {
        "normal" => "normal_dispatch",
        "misfire_fire_once" | "misfire_catch_up" => "misfire_catch_up",
        "misfire_skip"
        | "misfire_skipped_collapse"
        | "misfire_skipped_bounded"
        | "misfire_skipped_window" => "misfire_skip",
        "recovery" | "recovery_thread_lost" => "recovery",
        "overlap_policy_skip" => "overlap_skip",
        "manual" => "manual_run",
        _ => NOT_RECORDED,
    }
}

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let (schedule_id, scheduled_at) = parse_fire_id(&req.fire_id)?;
    let scheduler = crate::api_state::selected_scheduler(state.as_ref())
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let _read_guard = scheduler
        .acquire_read()
        .await
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let db = scheduler.scheduler_db();

    let spec = db
        .get_spec(&schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    // The owner is judged before the fire is looked up, so a caller who may
    // not see the schedule learns nothing about its fires.
    let sees_node_owned = super::scheduler_list::operator_sees_node_owned(state.as_ref(), &ctx);
    if sees_node_owned
        && super::scheduler_list::visible_to(&spec.execution.authority, &ctx.fingerprint, true)
    {
        // visible
    } else {
        ctx.require_owner(Some(spec.execution.principal_id()))?;
    }

    let journal = read_fire_journal_entries(scheduler.app_root(), &schedule_id, &req.fire_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let projected = db
        .get_fire(&req.fire_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let terminal = journal
        .iter()
        .rev()
        .find(|entry| is_terminal_fire_status(&entry.status));
    let fire: FireRecord = match (journal.last(), projected) {
        (Some(latest), _) => latest.clone(),
        (None, Some(row)) => row,
        (None, None) => return Err(HandlerError::NotFound),
    };

    let or_not_recorded = |value: Option<&String>| match value {
        Some(value) => json!(value),
        None => json!(NOT_RECORDED),
    };
    Ok(json!({
        "fire_id": fire.fire_id,
        "schedule_id": fire.schedule_id,
        "exists": {
            "schedule_id": fire.schedule_id,
            "scheduled_at": scheduled_at,
            "reserved_at": fire.reserved_at,
            "trigger_reason": fire.trigger_reason,
        },
        "origin": {
            "schedule_authority": spec.execution.authority,
            "schedule_project_root": spec.project_root,
            "project_authority": fire.project_authority,
            "schedule_spec_hash": fire.schedule_spec_hash,
            "schedule_spec_current": fire.schedule_spec_hash == spec.spec_hash,
            "signer_fingerprint": fire.signer_fingerprint,
        },
        "policy": {
            "misfire_policy": spec.misfire_policy,
            "overlap_policy": spec.overlap_policy,
            "recorded_for_current_spec": fire.schedule_spec_hash == spec.spec_hash,
        },
        "what_happened": {
            "status": fire.status,
            "outcome": or_not_recorded(fire.outcome.as_ref()),
            "trigger_reason": fire.trigger_reason,
            "dispatched_at": fire.dispatched_at,
            "completed_at": fire.completed_at,
        },
        "thread_id": or_not_recorded(fire.thread_id.as_ref()),
        "terminal": {
            "durable": terminal.is_some(),
            "status": terminal.map(|entry| entry.status.as_str()),
            "completed_at": terminal.and_then(|entry| entry.completed_at),
        },
        "path_class": path_class(&fire.trigger_reason),
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/explain_fire",
    endpoint: "scheduler.explain_fire",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manual_fire_id_parses_to_its_own_instant() {
        let (schedule, at) = parse_fire_id("nightly@manual-1700000000000").unwrap();
        assert_eq!(schedule, "nightly");
        assert_eq!(at, 1_700_000_000_000);
    }

    #[test]
    fn a_fire_id_must_be_canonical() {
        assert_eq!(
            parse_fire_id("nightly@1700000000000").unwrap().1,
            1_700_000_000_000
        );
        for bad in [
            "",
            "nightly",
            "@1",
            "nightly@",
            "nightly@-1",
            "nightly@01",
            "nightly@+1",
            "nightly@1.5",
            "../x@1",
            "a b@1",
            "nightly@manual-",
            "nightly@manual-01",
            "nightly@manual--1",
            "nightly@manual-manual-1",
        ] {
            assert!(
                matches!(parse_fire_id(bad), Err(HandlerError::BadRequest(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_path_class_comes_only_from_a_recorded_reason() {
        assert_eq!(path_class("normal"), "normal_dispatch");
        assert_eq!(path_class("misfire_catch_up"), "misfire_catch_up");
        assert_eq!(path_class("misfire_skipped_window"), "misfire_skip");
        assert_eq!(path_class("recovery_thread_lost"), "recovery");
        assert_eq!(path_class("overlap_policy_skip"), "overlap_skip");
        assert_eq!(path_class("manual"), "manual_run");
        assert_eq!(path_class("manual_resume"), NOT_RECORDED);
        assert_eq!(path_class(""), NOT_RECORDED);
    }
}
