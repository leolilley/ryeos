//! The node's value resolvers: how the service gate reads the word a record
//! declares for a request's value. A service item's capability clause names
//! one (`declared_by: { resolver: <name>, record_field: <field> }`); the gate
//! calls the resolver registered here by that name, once the caller is judged
//! for the record.

use ryeos_app::state::AppState;
use ryeos_app::value_resolvers::{ResolveValue, Resolved, ValueResolvers};

fn internal(error: impl std::fmt::Display) -> String {
    format!("{error:#}")
}

/// A hosted session route, named by the chain's root thread id: the word the
/// chain's current placement signed for the route in its worker execution's
/// `route_acts`, read at that placement, which the handler then acts at. A
/// chain with no placement, a placement with no hosted session, or a route
/// its execution does not admit, declares none.
fn session_route(
    state: &AppState,
    chain_root_id: &str,
    route_id: &str,
) -> Result<Resolved, String> {
    let Some(placement_thread_id) = state
        .state_store
        .current_chain_placement_thread_id(chain_root_id)
        .map_err(internal)?
    else {
        return Ok(Resolved::default());
    };
    let word = ryeos_app::dedicated_session_service::admitted_route_act(
        state,
        &placement_thread_id,
        route_id,
    )
    .map_err(internal)?;
    Ok(Resolved {
        word,
        at: Some(placement_thread_id),
    })
}

/// The resolvers this node registers.
pub fn registry() -> ValueResolvers {
    ValueResolvers::new(&[("session_route", session_route as ResolveValue)])
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_registry_names_the_session_route_resolver() {
        assert_eq!(
            super::registry().names().collect::<Vec<_>>(),
            ["session_route"]
        );
    }
}
