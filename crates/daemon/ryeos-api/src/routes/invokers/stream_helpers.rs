//! Shared helpers for envelope stream invokers.
//!
//! Gateway, subscription, and session stream invokers share lag-recovery logic,
//! terminal event detection, and envelope formatting. Those live here
//! to avoid duplication.

use crate::route_error::RouteDispatchError;
use crate::routes::caller_check::check_principal;
use crate::routes::invocation::RouteInvocationContext;
use crate::routes::secret_floor_gate::mask_envelope;
use ryeos_app::secret_floor::SecretFloor;
use ryeos_app::state_store::PersistedEventRecord;
use ryeos_app::stream_envelope::RouteStreamEnvelope;
use ryeos_runtime::authorizer::AuthorizationPolicy;
use ryeos_runtime::grant_check::{GrantRefusalReason, Owner, Refusal, Target};

/// Number of events to replay per batch during lag recovery.
pub const REPLAY_BATCH_SIZE: usize = 200;

pub const TERMINAL_EVENT_TYPES: &[&str] = &[
    "thread_completed",
    "thread_failed",
    "thread_cancelled",
    "thread_killed",
    "thread_timed_out",
    "thread_continued",
];

/// The byte budget of a stream's replay, which no replay service asks for:
/// `events/replay`'s signed `max_replay_bytes`, read at start. Before the
/// start has read it the route refuses with a typed 503.
pub fn shared_replay_budget(
    events: &ryeos_app::event_store_service::EventStoreService,
) -> Result<usize, RouteDispatchError> {
    events
        .shared_replay_budget()
        .map_err(|unset| RouteDispatchError::ServiceUnavailable {
            code: ryeos_app::event_store_service::ReplayBudgetUnset::CODE.to_owned(),
            message: unset.to_string(),
        })
}

pub fn is_terminal(event_type: &str) -> bool {
    TERMINAL_EVENT_TYPES.contains(&event_type)
}

/// Whether a thread event warrants a transient UI session hint ("look here"):
/// the thread appeared, started running, or settled. The running transition is
/// emitted as `thread_started` (see `StateStore::mark_thread_running`), so the
/// filter must name that, not `thread_running`.
pub fn is_lifecycle_hint(event_type: &str) -> bool {
    event_type == "thread_created" || event_type == "thread_started" || is_terminal(event_type)
}

/// Authoritative durable status implied by a lifecycle event.
pub fn lifecycle_status(event_type: &str) -> Option<&'static str> {
    match event_type {
        "thread_created" => Some("created"),
        "thread_started" => Some("running"),
        "thread_completed" => Some("completed"),
        "thread_failed" => Some("failed"),
        "thread_cancelled" => Some("cancelled"),
        "thread_killed" => Some("killed"),
        "thread_timed_out" => Some("timed_out"),
        "thread_continued" => Some("continued"),
        _ => None,
    }
}

pub fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "completed" | "failed" | "cancelled" | "killed" | "timed_out" | "continued"
    )
}

pub fn error_envelope(code: &str, message: &str) -> RouteStreamEnvelope {
    error_envelope_with(
        code,
        message,
        Some(serde_json::json!({ "retryable": false })),
    )
}

/// Emit a `stream_error` envelope. When `extras` is provided, its keys are
/// merged into the event payload alongside `code` and `error`. Existing
/// `code`/`error` keys in `extras` are ignored — the explicit args win.
pub fn error_envelope_with(
    code: &str,
    message: &str,
    extras: Option<serde_json::Value>,
) -> RouteStreamEnvelope {
    let mut payload = serde_json::Map::new();
    if let Some(serde_json::Value::Object(map)) = extras {
        for (k, v) in map {
            if k == "code" || k == "error" {
                continue;
            }
            payload.insert(k, v);
        }
    }
    payload.insert(
        "code".to_string(),
        serde_json::Value::String(code.to_string()),
    );
    payload.insert(
        "error".to_string(),
        serde_json::Value::String(message.to_string()),
    );
    RouteStreamEnvelope::new("stream_error", serde_json::Value::Object(payload))
}

/// One persisted record as a stream envelope for a caller. `floor` is the
/// caller's secret floor, built once for the stream: `None` is the operator,
/// whose records are unchanged; otherwise every node secret in the whole
/// record is replaced by the fixed marker before it is framed.
pub fn envelope_for_persisted_floored(
    ev: &PersistedEventRecord,
    floor: Option<&SecretFloor>,
) -> RouteStreamEnvelope {
    mask_envelope(floor, envelope_for_persisted(ev))
}

fn envelope_for_persisted(ev: &PersistedEventRecord) -> RouteStreamEnvelope {
    let payload = serde_json::to_value(ev).expect("PersistedEventRecord serializes");
    if ev.storage_class == "ephemeral" {
        RouteStreamEnvelope::new(ev.event_type.clone(), payload)
    } else {
        RouteStreamEnvelope::with_id(ev.chain_seq.to_string(), ev.event_type.clone(), payload)
    }
}

/// The capability a caller holds to follow a thread's or chain's events live:
/// the one the `threads.tail` service names, so a caller that was handed the
/// stream's address by that service already holds it.
const TAIL_CAPABILITY: &str = "ryeos.execute.service.threads/tail";

/// Refuse a caller whose grant does not carry the tail capability. The owner
/// check that follows still decides which chains the caller sees.
pub fn require_tail_capability(ctx: &RouteInvocationContext) -> Result<(), RouteDispatchError> {
    let principal = ctx
        .principal
        .as_ref()
        .ok_or(RouteDispatchError::Unauthorized)?;
    // The chain the stream reads is named later, by the owner check that
    // follows, so the capability is judged at no declared owner.
    check_principal(
        &ctx.state.authorizer,
        principal,
        &AuthorizationPolicy::require(TAIL_CAPABILITY),
        &Target::undeclared(),
    )
    .map(|_| ())
    .map_err(|_| {
        RouteDispatchError::Forbidden(format!("missing required capability: {TAIL_CAPABILITY}"))
    })
}

/// Refuse a caller that holds the tail capability at no scope at all. A
/// caller holding it at a narrower scope passes here: the thread's owner is
/// judged once the record is read ([`require_tail_at_owner`]), so a caller
/// without the capability learns nothing of which threads exist.
pub fn require_tail_capability_held(
    ctx: &RouteInvocationContext,
) -> Result<(), RouteDispatchError> {
    let principal = ctx
        .principal
        .as_ref()
        .ok_or(RouteDispatchError::Unauthorized)?;
    match check_principal(
        &ctx.state.authorizer,
        principal,
        &AuthorizationPolicy::require(TAIL_CAPABILITY),
        &Target::undeclared(),
    ) {
        Ok(_) => Ok(()),
        Err(Refusal::Grant(grant))
            if matches!(
                grant.reason,
                GrantRefusalReason::ScopeOutside { .. }
                    | GrantRefusalReason::ResourceOutside { .. }
            ) =>
        {
            Ok(())
        }
        Err(_) => Err(RouteDispatchError::Forbidden(format!(
            "missing required capability: {TAIL_CAPABILITY}"
        ))),
    }
}

/// Judge the tail capability at the owner of the thread `thread_id`, as the
/// `threads.tail` service is judged. A scope that does not reach the owner
/// answers as a thread that does not exist.
pub fn require_tail_at_owner(
    ctx: &RouteInvocationContext,
    thread_id: &str,
    owner: Option<ryeos_state::principal_id::PrincipalId>,
) -> Result<(), RouteDispatchError> {
    let principal = ctx
        .principal
        .as_ref()
        .ok_or(RouteDispatchError::Unauthorized)?;
    let target = Target {
        owner: owner.map_or(Owner::NoneDeclared, Owner::Known),
        resource: Some(thread_id.to_owned()),
    };
    match check_principal(
        &ctx.state.authorizer,
        principal,
        &AuthorizationPolicy::require(TAIL_CAPABILITY),
        &target,
    ) {
        Ok(_) => Ok(()),
        Err(Refusal::Grant(grant))
            if matches!(grant.reason, GrantRefusalReason::ScopeOutside { .. }) =>
        {
            Err(RouteDispatchError::NotFound)
        }
        Err(Refusal::Machine(machine)) => Err(RouteDispatchError::Internal(machine.cause)),
        Err(_) => Err(RouteDispatchError::Forbidden(format!(
            "missing required capability: {TAIL_CAPABILITY}"
        ))),
    }
}

pub fn is_ephemeral(ev: &PersistedEventRecord) -> bool {
    ev.storage_class == "ephemeral"
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(storage_class: &str, chain_seq: i64) -> PersistedEventRecord {
        PersistedEventRecord {
            event_id: chain_seq,
            event_hash: None,
            chain_root_id: "T-root".into(),
            chain_seq,
            thread_id: "T-root".into(),
            thread_seq: chain_seq,
            event_type: "cognition_out".into(),
            storage_class: storage_class.into(),
            ts: "2026-05-28T00:00:00Z".into(),
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload: json!({"delta": "hello"}),
        }
    }

    #[test]
    fn ephemeral_envelope_has_no_replay_id() {
        let env = envelope_for_persisted_floored(&record("ephemeral", 0), None);
        assert_eq!(env.event_type, "cognition_out");
        assert!(env.id.is_none());
    }

    #[test]
    fn a_non_operator_record_is_masked_whole_and_the_operator_record_is_unchanged() {
        const SECRET: &str = "sk-live-0123456789";
        let marker = ryeos_runtime::workload_client::SECRET_FLOOR_MARKER;
        let mut ev = record("indexed", 5);
        ev.payload = json!({"delta": format!("a {SECRET} b"), "nested": [format!("{SECRET}")]});
        let floor = SecretFloor::from_values(vec![SECRET.to_owned()]);

        let masked = envelope_for_persisted_floored(&ev, Some(&floor));
        assert_eq!(masked.id.as_deref(), Some("5"));
        let text = masked.payload.to_string();
        assert!(!text.contains(SECRET), "{text}");
        assert!(text.contains(marker), "{text}");
        assert_eq!(masked.payload["payload"]["delta"], format!("a {marker} b"));

        let operator = envelope_for_persisted_floored(&ev, None);
        assert_eq!(operator, envelope_for_persisted(&ev));
        assert!(operator.payload.to_string().contains(SECRET));
    }

    #[test]
    fn durable_envelope_has_chain_seq_id() {
        let env = envelope_for_persisted_floored(&record("indexed", 42), None);
        assert_eq!(env.id.as_deref(), Some("42"));
    }

    #[test]
    fn terminal_helpers_include_continuation() {
        assert!(is_terminal("thread_continued"));
        assert!(is_terminal_status("continued"));
        assert!(!is_terminal("continuation_requested"));
        assert!(!is_terminal_status("running"));
    }

    #[test]
    fn lifecycle_hint_names_the_emitted_running_event() {
        // The running transition is emitted as `thread_started`, not
        // `thread_running` — guard against the firehose filter drifting back.
        assert!(is_lifecycle_hint("thread_started"));
        assert!(!is_lifecycle_hint("thread_running"));
        assert!(is_lifecycle_hint("thread_created"));
        assert!(is_lifecycle_hint("thread_completed"));
        assert!(is_lifecycle_hint("thread_cancelled"));
        // Non-lifecycle stream events do not warrant a hint.
        assert!(!is_lifecycle_hint("cognition_out"));
    }

    #[tokio::test]
    async fn a_stream_replay_before_the_start_reads_the_budget_answers_a_typed_503() {
        use axum::response::IntoResponse;
        use ryeos_app::event_store_service::{EventStoreService, ReplayBudgetUnset};
        let (_tmp, _store_owner, state) = crate::test_support::build_test_state();
        assert_eq!(shared_replay_budget(&state.events).unwrap(), 6_291_456);

        let unset = EventStoreService::new(state.state_store.clone());
        let refused = shared_replay_budget(&unset).unwrap_err();
        let RouteDispatchError::ServiceUnavailable { code, message } = &refused else {
            panic!("not a node-cause refusal: {refused:?}");
        };
        assert_eq!(code, ReplayBudgetUnset::CODE);
        assert!(message.contains("max_replay_bytes"), "{message}");
        assert!(message.contains("service:events/replay"), "{message}");
        assert_eq!(
            refused.into_response().status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
