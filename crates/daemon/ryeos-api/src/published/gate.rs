//! Which `/published` shapes serve: only what the node's live no-key role
//! holds. The role is read for every request, so a capability removed from it
//! stops that shape on the next request with no restart.
//!
//! The refusal is the same for every path of a shape and is made before any
//! lookup, so it never says whether a publication, a hash or a node exists.

use axum::http::StatusCode;
use ryeos_app::state::AppState;
use ryeos_runtime::authorizer::AuthorizationPolicy;
use ryeos_runtime::grant_check::{Refusal, Target};
use serde_json::json;

use super::{PublishedRoute, Refused, route_capability};
use crate::routes::invokers::none_invocation::no_key_grant_now;
use crate::routes::response_modes::execute_mode::MISSING_REQUIRED_CAPABILITY;

/// Admit `route` when the no-key role holds its capability.
pub(super) fn require(app: &AppState, route: PublishedRoute) -> Result<(), Refused> {
    let capability = route_capability(route);
    let grant = no_key_grant_now(app).map_err(Refused::unavailable)?;
    match app.authorizer.check(
        &grant,
        &AuthorizationPolicy::require_all(&[capability]),
        &Target::undeclared(),
    ) {
        Ok(_) => Ok(()),
        Err(Refusal::Grant(refusal)) => Err(Refused::new(
            StatusCode::FORBIDDEN,
            MISSING_REQUIRED_CAPABILITY,
        )
        .with(json!({ "required": refusal.required }))),
        Err(other) => Err(Refused::unavailable(other)),
    }
}
