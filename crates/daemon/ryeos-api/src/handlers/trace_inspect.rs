//! `trace.inspect` — read-only normalized view over durable event replay.
//!
//! Every normalized row carries a verifiable event reference, and the raw
//! persisted event remains available for domain-specific consumers.
//!
//! The service gate judges the caller's capability scope at the owner of the
//! thread or chain root the request names. A chain-wide trace shows the
//! events of the chain's threads that scope reaches; a scope-any holder sees
//! the whole chain.

use std::sync::Arc;

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::state::AppState;
use ryeos_app::state_store::PersistedEventRecord;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;

use super::default_replay_limit;

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.trace/inspect";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub chain_root_id: Option<String>,
    #[serde(default)]
    pub after_chain_seq: Option<i64>,
    #[serde(default = "default_replay_limit")]
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
struct EventRef {
    chain_root_id: String,
    thread_id: String,
    chain_seq: i64,
    thread_seq: i64,
    event_hash: String,
    event_type: String,
}

#[derive(Debug, Clone, Serialize)]
struct TraceEvent {
    event_ref: EventRef,
    event_type: String,
    ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_anchor: Option<Value>,
    raw_event: PersistedEventRecord,
}

#[derive(Debug, Clone, Serialize)]
struct StateAnchor {
    event_ref: EventRef,
    anchor: Value,
}

fn event_ref(event: &PersistedEventRecord) -> Result<EventRef, HandlerError> {
    let event_hash = event.event_hash.clone().ok_or_else(|| {
        HandlerError::Internal(format!(
            "durable event {} in chain {} has no event_hash",
            event.chain_seq, event.chain_root_id
        ))
    })?;
    Ok(EventRef {
        chain_root_id: event.chain_root_id.clone(),
        thread_id: event.thread_id.clone(),
        chain_seq: event.chain_seq,
        thread_seq: event.thread_seq,
        event_hash,
        event_type: event.event_type.clone(),
    })
}

fn state_anchor_payload(event: &PersistedEventRecord) -> Option<Result<Value, String>> {
    if event.event_type != "milestone" {
        return None;
    }
    if event.payload.get("kind").and_then(Value::as_str) != Some("state_anchor") {
        return None;
    }
    let anchor = match ryeos_state::objects::StateAnchorMilestone::from_value(event.payload.clone())
    {
        Ok(anchor) => anchor,
        Err(error) => return Some(Err(format!("{error:#}"))),
    };
    serde_json::to_value(anchor.payload)
        .map_err(|error| error.to_string())
        .into()
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    // The service gate judged the caller's scope at the owner of the thread
    // the request names.
    match (&req.thread_id, &req.chain_root_id) {
        (Some(_), Some(_)) | (None, None) => {
            return Err(HandlerError::BadRequest(
                "trace.inspect requires exactly one of thread_id or chain_root_id".to_string(),
            ));
        }
        _ => {}
    }

    let (chain_root_id, thread_id) = match (&req.chain_root_id, &req.thread_id) {
        (Some(chain_root_id), None) => {
            let root = state
                .state_store
                .get_thread(chain_root_id)
                .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
            match root {
                Some(detail) => crate::owner_filter::require_seat_reaches_thread(
                    &ctx,
                    &state,
                    &detail.thread_id,
                )?,
                None => return Err(HandlerError::NotFound),
            }
            (chain_root_id.clone(), None)
        }
        (None, Some(thread_id)) => {
            let thread = state
                .state_store
                .get_thread(thread_id)
                .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
            match thread {
                Some(detail) => {
                    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, thread_id)?;
                    (detail.chain_root_id, Some(thread_id.clone()))
                }
                None => return Err(HandlerError::NotFound),
            }
        }
        _ => unreachable!("validated above"),
    };

    let byte_budget = state
        .events
        .shared_replay_budget()
        .map_err(|unset| unset.refusal())?;
    let result = state
        .events
        .replay(&EventReplayParams {
            thread_id: thread_id.clone(),
            chain_root_id: Some(chain_root_id.clone()),
            after_chain_seq: req.after_chain_seq,
            limit: req.limit,
            event_types: None,
            byte_budget,
        })
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    // A chain-wide trace keeps the events of the chain's threads the caller's
    // scope reaches; `next_cursor` comes from the unfiltered page, so the
    // cursor advances over events the caller may not see.
    let raw_events = if thread_id.is_none() {
        OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY)
            .retain_events(&state, result.events)?
    } else {
        result.events
    };
    let mut events = Vec::with_capacity(raw_events.len());
    let mut state_anchors = Vec::new();
    let mut warnings = Vec::new();
    for raw_event in raw_events {
        let reference = event_ref(&raw_event)?;
        let anchor = match state_anchor_payload(&raw_event) {
            Some(Ok(anchor)) => Some(anchor),
            Some(Err(error)) => {
                warnings.push(json!({
                    "code": "malformed_state_anchor",
                    "event_ref": reference,
                    "message": error,
                }));
                None
            }
            None => None,
        };
        if let Some(anchor_value) = anchor.clone() {
            state_anchors.push(StateAnchor {
                event_ref: reference.clone(),
                anchor: anchor_value,
            });
        }
        events.push(TraceEvent {
            event_ref: reference,
            event_type: raw_event.event_type.clone(),
            ts: raw_event.ts.clone(),
            state_anchor: anchor,
            raw_event,
        });
    }

    Ok(json!({
        "scope": {
            "chain_root_id": chain_root_id,
            "thread_id": thread_id,
        },
        "events": events,
        "state_anchors": state_anchors,
        "warnings": warnings,
        "next_cursor": result.next_cursor,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:trace/inspect",
    endpoint: "trace.inspect",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn persisted_event(event_type: &str, payload: Value) -> PersistedEventRecord {
        PersistedEventRecord {
            event_id: 1,
            event_hash: Some("a".repeat(64)),
            chain_root_id: "T-root".to_string(),
            chain_seq: 1,
            thread_id: "T-root".to_string(),
            thread_seq: 1,
            event_type: event_type.to_string(),
            storage_class: "indexed".to_string(),
            ts: "2026-07-08T00:00:00Z".to_string(),
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload,
        }
    }

    #[test]
    fn state_anchor_payload_uses_nested_milestone_shape() {
        let event = persisted_event(
            "milestone",
            json!({
                "kind": "state_anchor",
                "payload": {
                    "schema_version": 3,
                    "label": "arc.sim_state",
                    "state_digest": format!("sha256:{}", "b".repeat(64)),
                    "manifest_ref": format!("cas:{}", "b".repeat(64)),
                    "runtime": {"kind": "tool", "item_ref": "tool:test/restore"},
                    "metadata": {}
                },
                "subject": {
                    "kind": "graph",
                    "graph_run_id": "G-test",
                    "definition_ref": "graph:test/solve",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "n1",
                    "step": 3
                }
            }),
        );

        let anchor = state_anchor_payload(&event)
            .expect("current state-anchor contract")
            .expect("state anchor");
        assert_eq!(anchor["label"], "arc.sim_state");
        assert_eq!(anchor.get("node"), None);
    }

    #[test]
    fn predecessor_state_anchor_contract_is_reported_for_degraded_projection() {
        let event = persisted_event(
            "milestone",
            json!({
                "kind": "state_anchor",
                "payload": {
                    "schema_version": 1,
                    "label": "old",
                    "state_digest": format!("sha256:{}", "b".repeat(64)),
                    "manifest_ref": format!("cas:{}", "b".repeat(64)),
                    "runtime": {},
                    "metadata": {}
                },
                "subject": {
                    "kind": "graph",
                    "graph_run_id": "G-test",
                    "definition_ref": "graph:test/solve",
                    "effective_definition_digest": "d".repeat(64),
                    "node": "n1",
                    "step": 3
                }
            }),
        );
        assert!(
            state_anchor_payload(&event)
                .expect("state-anchor event")
                .unwrap_err()
                .to_string()
                .contains("stored schema=1")
        );
    }

    #[test]
    fn event_ref_requires_durable_hash() {
        let mut event = persisted_event("milestone", json!({}));
        assert_eq!(event_ref(&event).unwrap().event_hash, "a".repeat(64));

        event.event_hash = None;
        assert!(matches!(event_ref(&event), Err(HandlerError::Internal(_))));
    }
}
