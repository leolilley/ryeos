//! The node's value resolvers: how the service gate reads the word a record
//! declares for a request's value. A service item's capability clause names
//! one (`declared_by: { resolver: <name>, record_field: <field> }`); the gate
//! calls the resolver registered here by that name, once the caller is judged
//! for the record.

use ryeos_app::state::AppState;
use ryeos_app::value_resolvers::{ResolveValue, ValueResolvers};

fn internal(error: impl std::fmt::Display) -> String {
    format!("{error:#}")
}

/// A hosted session route, named by the chain's root thread id: the word the
/// chain's current placement signed for the route in its worker execution's
/// `route_acts`. A chain with no placement, or a route its execution does not
/// admit, declares none.
fn session_route(
    state: &AppState,
    chain_root_id: &str,
    route_id: &str,
) -> Result<Option<String>, String> {
    let Some(placement_thread_id) = state
        .state_store
        .current_chain_placement_thread_id(chain_root_id)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    ryeos_app::dedicated_session_service::admitted_route_act(state, &placement_thread_id, route_id)
        .map_err(internal)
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
