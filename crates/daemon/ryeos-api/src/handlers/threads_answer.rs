//! `threads.answer` — answer a running thread's request for input.
//!
//! The service gate judges the caller's `ryeos.act.thread.answer` at the
//! thread's owner, so a thread outside the caller's scope answers as one that
//! does not exist. The answer is recorded as the cause of the `run_resumed`
//! that ends the run's wait (`ryeos_app::input_request::answer`); a replay of
//! the same answer changes nothing, and a stop on the run wins over it.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::input_request::{
    ASK_ALREADY_ANSWERED, ASK_NOT_PENDING, ASK_OPTION_UNKNOWN, ASK_STALE, ASK_UNKNOWN, Answer,
    Answered, InputRefusal, THREAD_STOPPED,
};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    pub ask_id: String,
    pub request_digest: String,
    pub option_set_digest: String,
    pub option_id: String,
}

fn status_of(code: &str) -> u16 {
    match code {
        ASK_UNKNOWN => 404,
        ASK_OPTION_UNKNOWN => 400,
        ASK_NOT_PENDING | ASK_STALE | ASK_ALREADY_ANSWERED | THREAD_STOPPED => 409,
        _ => 400,
    }
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    _proof: &ryeos_runtime::grant_check::Proof,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    // The service gate judged the caller's scope at the thread's owner.
    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &req.thread_id)?;
    let work_state = Arc::clone(&state);
    let (thread_id, ask_id) = (req.thread_id.clone(), req.ask_id.clone());
    let (request_digest, option_set_digest, option_id) = (
        req.request_digest.clone(),
        req.option_set_digest.clone(),
        req.option_id.clone(),
    );
    let answered_by = ctx.fingerprint.clone();
    // The answer holds a lock and reads the store, so it runs on a blocking
    // thread, not on one of the server's workers.
    let outcome = tokio::task::spawn_blocking(move || {
        ryeos_app::input_request::answer(
            &work_state,
            &Answer {
                thread_id: &thread_id,
                ask_id: &ask_id,
                request_digest: &request_digest,
                option_set_digest: &option_set_digest,
                option_id: &option_id,
                answered_by: &answered_by,
            },
        )
    })
    .await
    .map_err(|error| HandlerError::Internal(format!("the answer task failed: {error}")))?
    .map_err(|refusal| match refusal {
        InputRefusal::Refused { code, message } => typed_refusal(code, status_of(code), message),
        InputRefusal::Unavailable(detail) => HandlerError::Internal(detail),
    })?;
    Ok(json!({
        "thread_id": req.thread_id,
        "ask_id": req.ask_id,
        "outcome": match outcome {
            Answered::Resumed => "resumed",
            Answered::Replay => "replay",
        },
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/answer",
    endpoint: "threads.answer",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};
