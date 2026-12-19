//! `threads.timeline` — a chain's events folded into timeline items by the
//! installed timeline definition.
//!
//! The service gate judges the caller's scope at the named root thread's
//! owner. The named thread must be the chain's root, and each entry is shown
//! only when the caller's scope reaches the owner of the thread it belongs
//! to: a scope-any holder sees the whole chain, a scope-own holder its
//! identity's threads. The fold itself is the shared host in
//! [`crate::timeline_host`]; the UI endpoint serves the same response under a
//! browser-seat authorisation.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;
use crate::timeline_host::{ThreadFilter, TimelineParams, timeline_response};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.threads/timeline";

/// The named thread is the chain's root. Anything else is indistinguishable
/// from a missing chain.
fn require_chain_root(
    wanted_chain_root_id: &str,
    thread_chain_root_id: &str,
) -> Result<(), HandlerError> {
    if thread_chain_root_id != wanted_chain_root_id {
        return Err(HandlerError::NotFound);
    }
    Ok(())
}

pub async fn handle(
    params: Value,
    ctx: HandlerContext,
    proof: &Proof,
    state: Arc<AppState>,
) -> Result<Value> {
    let params = TimelineParams::parse(params)?;
    let root = state
        .state_store
        .get_thread(&params.chain_root_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or(HandlerError::NotFound)?;
    require_chain_root(&params.chain_root_id, &root.chain_root_id)?;
    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &root.thread_id)?;
    let scope = OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY);
    if scope == OwnerFilter::Every {
        return timeline_response(&state, &params, &root.status, &root.item_ref, None);
    }
    // The chain can hold threads of other owners; each entry is judged by the
    // owner of its own thread.
    let reaches = |thread_id: &str| {
        state
            .state_store
            .get_thread(thread_id)
            .ok()
            .flatten()
            .and_then(|detail| {
                ryeos_app::record_owner::stamped_owner(
                    &state,
                    &detail.chain_root_id,
                    &detail.thread_id,
                )
                .ok()
            })
            .is_some_and(|owner| scope.admits(owner.as_ref()))
    };
    let filter = ThreadFilter { admits: &reaches };
    timeline_response(&state, &params, &root.status, &root.item_ref, Some(&filter))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/timeline",
    endpoint: "threads.timeline",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move { handle(params, ctx, &proof, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::build_test_state;

    #[test]
    fn the_chain_root_is_allowed() {
        require_chain_root("T-1", "T-1").unwrap();
    }

    #[test]
    fn a_thread_that_is_not_the_chain_root_is_refused() {
        let refused = require_chain_root("T-2", "T-1");
        assert!(matches!(refused, Err(HandlerError::NotFound)));
    }

    #[test]
    fn a_missing_definition_is_refused_clearly() {
        let (_dir, _store, state) = build_test_state();
        let params = TimelineParams::parse(serde_json::json!({"chain_root_id": "T-1"})).unwrap();
        let error = timeline_response(&state, &params, "running", "", None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("timeline definition is not installed"),
            "{error:#}"
        );
        assert!(matches!(
            error.downcast_ref::<HandlerError>(),
            Some(HandlerError::Conflict(_))
        ));
    }
}
