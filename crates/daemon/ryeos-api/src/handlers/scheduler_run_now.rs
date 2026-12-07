//! `scheduler.run_now` — fire one occurrence of a schedule by hand.
//!
//! The owner's act: a schedule's owner (or, for a node-owned schedule, a
//! verified local operator, as for pause and resume) asks for one fire now.
//! The timer loop owns dispatch, so the request goes to it and the answer
//! comes back; the fire it makes is an ordinary `dispatch_fire`, recorded
//! with `trigger_reason` `manual`, so the schedule's own boundaries, cursor,
//! `max_fires` and next fire do not move.
//!
//! Refusals are typed and happen before anything is claimed: a paused
//! schedule (`schedule_paused`), a `skip` overlap policy with a fire still
//! running (`schedule_overlap_skip`), and a same-millisecond collision
//! (`run_now_collision`). A schedule whose authority cannot hold is refused
//! before the claim too, with the `authority_*` code a timed fire would
//! record: no fire row is written and the schedule is not paused.

use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_scheduler::RunNowOutcome;

pub const SCHEDULE_PAUSED: &str = "schedule_paused";
pub const SCHEDULE_OVERLAP_SKIP: &str = "schedule_overlap_skip";
pub const RUN_NOW_RUNTIME_BUSY: &str = "run_now_runtime_busy";
pub const RUN_NOW_COLLISION: &str = "run_now_collision";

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
    ryeos_scheduler_contract::validate_schedule_id(&req.schedule_id)
        .map_err(|e| HandlerError::BadRequest(format!("{e:#}")))?;
    let scheduler = crate::api_state::selected_scheduler(state.as_ref())
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    // A read guard: no schedule is written, and it holds off a runtime
    // mutation while the timer loop dispatches.
    let _read_guard = scheduler
        .acquire_read()
        .await
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    let spec = scheduler
        .scheduler_db()
        .get_spec(&req.schedule_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    authorize(
        &ctx,
        spec.execution.principal_id(),
        scheduler.identity().principal_id(),
    )?;

    let outcome = scheduler
        .run_now(&req.schedule_id)
        .await
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    outcome_response(&req.schedule_id, outcome)
}

/// The same owner rule as pause and resume: the node's own schedules answer to
/// any verified local caller, anyone else's only to its owner, and a caller
/// who is neither sees the schedule as not found.
fn authorize(
    ctx: &crate::handler_context::HandlerContext,
    owner: &str,
    node_principal: &str,
) -> Result<(), HandlerError> {
    if owner == node_principal {
        ctx.require_verified()
    } else {
        ctx.require_owner(Some(owner))
    }
}

fn outcome_response(schedule_id: &str, outcome: RunNowOutcome) -> Result<Value, HandlerError> {
    let refusal = |code: &str, error: &str| HandlerError::Structured {
        code: code.to_owned(),
        status: 409,
        body: json!({ "code": code, "error": error, "schedule_id": schedule_id }),
    };
    match outcome {
        RunNowOutcome::Dispatched { fire_id, thread_id } => Ok(json!({
            "schedule_id": schedule_id,
            "fire_id": fire_id,
            "thread_id": thread_id,
            "trigger_reason": ryeos_state::gc::retention::MANUAL_TRIGGER_REASON,
        })),
        RunNowOutcome::Paused => Err(refusal(
            SCHEDULE_PAUSED,
            "the schedule is paused; resume it before running it",
        )),
        RunNowOutcome::OverlapSkip => Err(refusal(
            SCHEDULE_OVERLAP_SKIP,
            "the schedule's overlap policy is skip and a fire is still running",
        )),
        RunNowOutcome::Collision => Err(refusal(
            RUN_NOW_COLLISION,
            "another fire already holds this instant; try again",
        )),
        RunNowOutcome::RuntimeBusy => Err(HandlerError::Structured {
            code: RUN_NOW_RUNTIME_BUSY.to_owned(),
            status: 503,
            body: json!({
                "code": RUN_NOW_RUNTIME_BUSY,
                "error": "a runtime mutation is in progress; nothing was run, try again",
                "schedule_id": schedule_id,
                "retryable": true,
            }),
        }),
        RunNowOutcome::AuthorityRefused { outcome } => Err(HandlerError::Structured {
            code: outcome.clone(),
            status: 409,
            body: json!({
                "code": outcome,
                "error": "the schedule's authority no longer holds; nothing was run",
                "schedule_id": schedule_id,
            }),
        }),
        RunNowOutcome::Refused { fire_id, outcome } => Err(HandlerError::Structured {
            code: outcome.clone(),
            status: 409,
            body: json!({
                "code": outcome,
                "error": "the fire was claimed and refused at admission",
                "schedule_id": schedule_id,
                "fire_id": fire_id,
            }),
        }),
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/run_now",
    endpoint: "scheduler.run_now",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.scheduler/run_now"],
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

    fn code(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, status, .. } => {
                assert_eq!(status, 409);
                code
            }
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_dispatched_fire_answers_its_ids_and_says_it_was_manual() {
        let answer = outcome_response(
            "nightly",
            RunNowOutcome::Dispatched {
                fire_id: "nightly@1".to_owned(),
                thread_id: "T-x".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(answer["fire_id"], "nightly@1");
        assert_eq!(answer["trigger_reason"], "manual");
    }

    #[test]
    fn each_refusal_has_its_own_typed_code() {
        let paused = outcome_response("s", RunNowOutcome::Paused).unwrap_err();
        let skip = outcome_response("s", RunNowOutcome::OverlapSkip).unwrap_err();
        let collision = outcome_response("s", RunNowOutcome::Collision).unwrap_err();
        assert_eq!(code(paused), SCHEDULE_PAUSED);
        assert_eq!(code(skip), SCHEDULE_OVERLAP_SKIP);
        assert_eq!(code(collision), RUN_NOW_COLLISION);
        let lapsed = outcome_response(
            "s",
            RunNowOutcome::AuthorityRefused {
                outcome: "authority_expired".to_owned(),
            },
        )
        .unwrap_err();
        assert_eq!(code(lapsed), "authority_expired");
        let busy = outcome_response("s", RunNowOutcome::RuntimeBusy).unwrap_err();
        match busy {
            HandlerError::Structured { code, status, body } => {
                assert_eq!(code, RUN_NOW_RUNTIME_BUSY);
                assert_eq!(status, 503);
                assert_eq!(body["retryable"], true);
            }
            other => panic!("expected a structured refusal, got {other:?}"),
        }
    }

    #[test]
    fn only_the_owner_may_run_a_schedule_and_a_stranger_sees_it_as_not_found() {
        use crate::handler_context::HandlerContext;
        let owner = HandlerContext::new("fp:owner".to_owned(), Vec::new(), true);
        let stranger = HandlerContext::new("fp:stranger".to_owned(), Vec::new(), true);
        let unverified = HandlerContext::new("fp:owner".to_owned(), Vec::new(), false);
        authorize(&owner, "fp:owner", "fp:node").unwrap();
        assert!(matches!(
            authorize(&stranger, "fp:owner", "fp:node"),
            Err(HandlerError::NotFound)
        ));
        assert!(matches!(
            authorize(&unverified, "fp:owner", "fp:node"),
            Err(HandlerError::NotFound)
        ));
        // A schedule the node itself owns answers to any verified caller.
        authorize(&stranger, "fp:node", "fp:node").unwrap();
        assert!(authorize(&unverified, "fp:node", "fp:node").is_err());
    }
}
