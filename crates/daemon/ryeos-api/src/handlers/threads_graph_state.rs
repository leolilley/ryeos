//! `threads.graph-state` — the state variables a graph thread held at a step.
//!
//! The graph runtime records its state beside each durable checkpoint, as one
//! `graph_state_recorded` event, or notes that the state was over the signed
//! bound and says how large it was. This reads those events. One step can
//! hold more than one (a retried node writes a checkpoint per attempt): the
//! latest one answers, and it names its `retry_attempt`.
//!
//! The service gate judges the caller's scope at the thread's owner; a thread
//! outside that scope answers as one that does not exist. A thread that
//! recorded no state at all answers `graph_state_not_recorded`, which is not
//! the answer for a step the thread never had (`graph_step_not_found`).

use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

const EVENT_TYPE: &str = "graph_state_recorded";
const PAGE_LIMIT: usize = 100;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    #[serde(default)]
    pub step: Option<u32>,
}

fn not_found(code: &str, message: String) -> HandlerError {
    HandlerError::Structured {
        code: code.to_owned(),
        status: 404,
        body: json!({"code": code, "error_code": code, "message": message}),
    }
}

/// Fold one recorded event into the best match so far. With a step named,
/// only that step's events count and the latest wins; with none, the latest
/// event of the highest step wins.
fn fold(best: Option<Value>, event: Value, step: Option<u32>) -> Option<Value> {
    let step_of = |event: &Value| event.get("step").and_then(Value::as_u64);
    let Some(this) = step_of(&event) else {
        return best;
    };
    match (step, &best) {
        (Some(wanted), _) if u64::from(wanted) != this => best,
        (Some(_), _) => Some(event),
        (None, Some(current)) if step_of(current).is_some_and(|held| held > this) => best,
        (None, _) => Some(event),
    }
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let thread = state
        .state_store
        .get_thread(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;
    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &thread.thread_id)?;

    // Only the current best match is kept while paging: with a step named,
    // the last event of that step; with none, the last event of the highest
    // step so far. Events arrive in chain order.
    let mut recorded_any = false;
    let mut best: Option<Value> = None;
    let mut after = None;
    let byte_budget = state
        .events
        .shared_replay_budget()
        .map_err(|unset| unset.refusal())?;
    loop {
        let page = state
            .events
            .replay(&EventReplayParams {
                thread_id: Some(req.thread_id.clone()),
                chain_root_id: None,
                after_chain_seq: after,
                limit: PAGE_LIMIT,
                event_types: Some(vec![EVENT_TYPE.to_owned()]),
                byte_budget,
            })
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
        for event in page.events {
            recorded_any = true;
            best = fold(best, event.payload, req.step);
        }
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => break,
        }
    }

    if !recorded_any {
        return Err(not_found(
            "graph_state_not_recorded",
            format!("thread {} recorded no graph state", req.thread_id),
        ));
    }
    let Some(event) = best else {
        return Err(not_found(
            "graph_step_not_found",
            format!(
                "thread {} recorded no state for step {}",
                req.thread_id,
                req.step.unwrap_or_default()
            ),
        ));
    };
    let mut answer = json!({
        "thread_id": req.thread_id,
        "graph_run_id": event.get("graph_run_id"),
        "step": event.get("step"),
        "next_node": event.get("next_node"),
        "retry_attempt": event.get("retry_attempt"),
    });
    for field in ["state", "state_omitted"] {
        if let Some(value) = event.get(field) {
            answer[field] = value.clone();
        }
    }
    Ok(answer)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/graph-state",
    endpoint: "threads.graph-state",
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
    use super::*;

    fn event(step: u32, attempt: u32, marker: &str) -> Value {
        json!({"graph_run_id": "G", "step": step, "next_node": "n",
               "retry_attempt": attempt, "state": {"marker": marker}})
    }

    fn fold_all(events: Vec<Value>, step: Option<u32>) -> Option<Value> {
        events
            .into_iter()
            .fold(None, |best, event| fold(best, event, step))
    }

    #[test]
    fn an_event_without_a_step_leaves_the_best_match_alone() {
        let events = vec![
            json!({"step": 1, "state": {"marker": "a"}}),
            json!({"state": {"marker": "stray"}}),
        ];
        assert_eq!(
            fold_all(events.clone(), None).unwrap()["state"]["marker"],
            "a"
        );
        assert_eq!(fold_all(events, Some(1)).unwrap()["state"]["marker"], "a");
    }

    #[test]
    fn the_latest_event_of_a_step_answers() {
        let events = vec![event(1, 0, "a"), event(2, 1, "b"), event(2, 2, "c")];
        assert_eq!(
            fold_all(events.clone(), Some(2)).unwrap()["state"]["marker"],
            "c"
        );
        assert_eq!(fold_all(events, Some(1)).unwrap()["state"]["marker"], "a");
    }

    #[test]
    fn no_step_answers_with_the_highest_steps_latest_event() {
        let events = vec![event(3, 0, "x"), event(1, 0, "a"), event(3, 1, "y")];
        assert_eq!(fold_all(events, None).unwrap()["state"]["marker"], "y");
    }

    #[test]
    fn a_step_never_recorded_has_no_answer() {
        let events = vec![event(1, 0, "a")];
        assert!(fold_all(events, Some(9)).is_none());
        assert!(fold_all(Vec::new(), None).is_none());
    }
}
