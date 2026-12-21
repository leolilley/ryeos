//! `commands.submit` — enqueue a command for an existing thread.
//!
//! The caller identity is derived from the injected `HandlerContext`,
//! not from a client-supplied `requested_by` field. This prevents
//! caller-forgery: only cryptographically verified callers get their
//! fingerprint recorded as `requested_by`.
//!
//! Scope: the service gate judges the caller's scope at the thread's owner,
//! so a caller can only submit control commands (cancel / kill / interrupt /
//! continue) to threads its scope reaches. This mirrors the read path
//! (`events/replay`) and the other control path (`threads/cancel`); a thread
//! outside the caller's scope answers as one that does not exist.

use std::sync::Arc;

use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::cascade::{CascadeMode, stop_thread_and_descendants};
use ryeos_app::command_service::CommandSubmitParams;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    pub command_type: String,
    #[serde(default)]
    pub params: Option<Value>,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    // The gate judged the caller's scope at the thread's owner; a browser
    // seat is judged by its own reader. The service layer also loads the
    // thread for its state-machine guard.
    let thread = state
        .state_store
        .get_thread(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;
    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &thread.thread_id)?;

    // Derive requested_by from verified caller context.
    // Only cryptographically verified callers get recorded.
    let requested_by = if ctx.is_present() {
        Some(ctx.fingerprint.clone())
    } else {
        None
    };

    let thread_id = req.thread_id.clone();
    let command_type = req.command_type.clone();
    let record = state
        .commands
        .submit(&CommandSubmitParams {
            thread_id: req.thread_id,
            command_type: req.command_type,
            requested_by,
            params: req.params,
        })
        .map_err(|e| {
            if let Some(refused) = e.downcast_ref::<ryeos_app::thread_acts::ThreadActNotSupported>()
            {
                refused.into_handler_error()
            } else if let Some(refused) =
                e.downcast_ref::<ryeos_app::thread_acts::CommandNotAllowed>()
            {
                refused.into_handler_error()
            } else {
                HandlerError::Internal(format!("{e:#}"))
            }
        })?;

    // Daemon-side immediate enforcement: a cancel/kill signals the target AND
    // cascades to its live descendants right now, regardless of whether the
    // target cooperatively handles its own command (a directive has no drain; a
    // graph blocked on an inline child cannot claim between nodes). kill hard-
    // SIGKILLs; cancel sends a graceful SIGTERM, which both runtimes now honour
    // as a cooperative cancel. A failure here is logged, not raised — the command
    // is already durably enqueued.
    let stop_mode = match command_type.as_str() {
        "kill" => Some(CascadeMode::Hard),
        "cancel" => Some(CascadeMode::Graceful),
        _ => None,
    };
    if let Some(mode) = stop_mode {
        let stop_state = Arc::clone(&state);
        let stop_thread_id = thread_id.clone();
        let stop_result = tokio::task::spawn_blocking(move || {
            stop_thread_and_descendants(&stop_state, &stop_thread_id, mode)
        })
        .await;
        match stop_result {
            Ok(Ok((report, cancelled_roots))) => {
                if !cancelled_roots.is_empty() {
                    ryeos_executor::execution::launch::kick_launch_window_after_discard(&state);
                }
                for root in cancelled_roots {
                    ryeos_executor::execution::launch::kick_follow_resume_if_ready(&state, &root);
                }
                tracing::info!(thread_id = %thread_id, command_type = %command_type,
                    report = %report, "cancel/kill signalled target and descendants");
            }
            Ok(Err(e)) => tracing::warn!(
                thread_id = %thread_id,
                command_type = %command_type,
                error = %e,
                "cancel/kill stop failed on command submit"
            ),
            Err(e) => tracing::warn!(
                thread_id = %thread_id,
                command_type = %command_type,
                error = %e,
                "cancel/kill stop worker failed on command submit"
            ),
        }
    }

    serde_json::to_value(record).map_err(|e| HandlerError::Internal(e.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:commands/submit",
    endpoint: "commands.submit",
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

    #[test]
    fn request_deserializes_without_requested_by() {
        let req: Request = serde_json::from_value(serde_json::json!({
            "thread_id": "t:123",
            "command_type": "cancel",
        }))
        .unwrap();
        assert_eq!(req.thread_id, "t:123");
    }

    #[test]
    fn spoofed_requested_by_is_rejected() {
        // requested_by is no longer a field on Request —
        // serde(deny_unknown_fields) must reject it.
        let result = serde_json::from_value::<Request>(serde_json::json!({
            "thread_id": "t:123",
            "command_type": "cancel",
            "requested_by": "fp:attacker",
        }));
        assert!(
            result.is_err(),
            "spoofed requested_by should be rejected by deny_unknown_fields"
        );
    }
}
