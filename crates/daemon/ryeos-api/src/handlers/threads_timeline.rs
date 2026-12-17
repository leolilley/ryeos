//! `threads.timeline` — a chain's events folded into timeline items by the
//! installed timeline definition.
//!
//! Authorised like `events.chain_replay`: the caller must own the chain's root
//! thread, and sees only the entries of threads they own (the admitted operator
//! sees the whole chain). The fold itself is the shared host in [`crate::timeline_host`]; the
//! UI endpoint serves the same response under a browser-seat authorisation.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use crate::timeline_host::{ThreadFilter, TimelineParams, timeline_response};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The caller owns the thread, and the thread is the chain's root. Anything
/// else is indistinguishable from a missing chain.
fn authorize_chain_root(
    trust: &ryeos_engine::trust::TrustStore,
    ctx: &HandlerContext,
    wanted_chain_root_id: &str,
    thread_chain_root_id: &str,
    owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<(), HandlerError> {
    ctx.require_owner(trust, owner)?;
    if thread_chain_root_id != wanted_chain_root_id {
        return Err(HandlerError::NotFound);
    }
    Ok(())
}

pub async fn handle(params: Value, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let params = TimelineParams::parse(params)?;
    let root = state
        .state_store
        .get_thread(&params.chain_root_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or(HandlerError::NotFound)?;
    authorize_chain_root(
        &state.engine.trust_store,
        &ctx,
        &params.chain_root_id,
        &root.chain_root_id,
        ryeos_app::record_owner::thread_owner(&state, &root.chain_root_id, &root.thread_id)?
            .as_ref(),
    )?;
    // The chain can hold threads other principals requested; only the admitted
    // operator sees those entries.
    if ryeos_app::operator_authority::require_admitted_operator(&state, &ctx).is_ok() {
        return timeline_response(&state, &params, &root.status, &root.item_ref, None);
    }
    let owns = |thread_id: &str| {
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
            .is_some_and(|owner| ctx.is_owner(&state.engine.trust_store, owner.as_ref()))
    };
    let filter = ThreadFilter { admits: &owns };
    timeline_response(&state, &params, &root.status, &root.item_ref, Some(&filter))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/timeline",
    endpoint: "threads.timeline",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| Box::pin(async move { handle(params, ctx, state).await }),
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::build_test_state;

    fn pid(digit: char) -> ryeos_state::principal_id::PrincipalId {
        format!("pid:v1:{}", digit.to_string().repeat(64))
            .parse()
            .unwrap()
    }

    fn owner() -> ryeos_state::principal_id::PrincipalId {
        pid('a')
    }

    /// A verified caller acting for the identity `digit` names.
    fn ctx(digit: char) -> HandlerContext {
        HandlerContext::new("fp:caller".to_string(), Vec::new(), true)
            .with_identity(Some(pid(digit)))
    }

    #[test]
    fn the_owner_of_the_chain_root_is_allowed() {
        authorize_chain_root(
            &ryeos_engine::trust::TrustStore::empty(),
            &ctx('a'),
            "T-1",
            "T-1",
            Some(&owner()),
        )
        .unwrap();
    }

    #[test]
    fn a_non_owner_is_refused_as_not_found() {
        let refused = authorize_chain_root(
            &ryeos_engine::trust::TrustStore::empty(),
            &ctx('b'),
            "T-1",
            "T-1",
            Some(&owner()),
        );
        assert!(matches!(refused, Err(HandlerError::NotFound)));
        let unowned = authorize_chain_root(
            &ryeos_engine::trust::TrustStore::empty(),
            &ctx('a'),
            "T-1",
            "T-1",
            None,
        );
        assert!(matches!(unowned, Err(HandlerError::NotFound)));
        let unverified = HandlerContext::new("fp:caller".to_string(), Vec::new(), false);
        let refused = authorize_chain_root(
            &ryeos_engine::trust::TrustStore::empty(),
            &unverified,
            "T-1",
            "T-1",
            Some(&owner()),
        );
        assert!(matches!(refused, Err(HandlerError::NotFound)));
    }

    #[test]
    fn a_thread_that_is_not_the_chain_root_is_refused() {
        let refused = authorize_chain_root(
            &ryeos_engine::trust::TrustStore::empty(),
            &ctx('a'),
            "T-2",
            "T-1",
            Some(&owner()),
        );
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
