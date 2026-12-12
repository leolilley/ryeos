//! `threads.attestation` — a launched thread's node-signed attestation, with
//! the thread facts it attests, for a verifier that holds the node's key.
//!
//! The admitted operator reads any thread; any other key reads only a thread
//! it owns, and a thread that is not the caller's answers as one that does not
//! exist. Every field goes to every permitted reader: the
//! verifier needs the whole statement, policy generation included, to check
//! the signature.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let Some(view) = state
        .threads
        .get_thread_view(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
    else {
        return Err(HandlerError::NotFound);
    };
    // The admitted operator, judged by key, audits any thread on its node;
    // every other key reads only a thread it owns.
    if ryeos_app::operator_authority::require_admitted_operator(&state, &ctx).is_err() {
        ctx.require_owner(
            &state.engine.trust_store,
            ryeos_app::record_owner::thread_owner(
                &state,
                &view.thread.chain_root_id,
                &view.thread.thread_id,
            )?
            .as_ref(),
        )?;
    }
    let record = state
        .state_store
        .job_attestation_record(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    Ok(match record {
        Some(record) => json!({
            "thread_id": req.thread_id,
            "attested": true,
            "attestation_hash": record.attestation_hash,
            "attestation": record.attestation,
            "record": {
                "thread_id": record.thread_id,
                "chain_root_id": record.chain_root_id,
                "item_ref": record.item_ref,
                "requested_by": record.requested_by,
                "backend_kind": record.backend_kind,
                "admitted_launch_capsule_hash": record.admitted_launch_capsule_hash,
            },
        }),
        // A thread born without a launch carries no attestation.
        None => json!({ "thread_id": req.thread_id, "attested": false }),
    })
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/attestation",
    endpoint: "threads.attestation",
    availability: ServiceAvailability::Both,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
