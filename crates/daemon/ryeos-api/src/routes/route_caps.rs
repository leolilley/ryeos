//! Capabilities a route itself requires of its caller.
//!
//! A route that hands the request to a service is judged by that service's
//! own `required_caps`. A route that reaches no service (a static route) has
//! no item to name what it requires, so it names it in its own signed
//! `required_caps`, conventionally `ryeos.serve.route.<id>`. The dispatcher
//! judges them against the caller's grant by the one check every other gate
//! uses, so a keyless caller reaches the route only while the node's no-key
//! role holds them.

use crate::route_error::{RouteConfigError, RouteDispatchError};
use crate::routes::compile::CompiledRoute;
use crate::routes::invocation::RoutePrincipal;
use ryeos_engine::route_raw::RawRouteSpec;
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::Target;

/// Stable public code of a caller that lacks a capability the route requires.
pub const ROUTE_CAPABILITY_MISSING: &str = "route_capability_missing";

/// Check a route's `required_caps` when the route table is built. A route
/// that reaches no service must name at least one, so none is served to a
/// caller that holds nothing.
pub(crate) fn validate_route_caps(
    raw: &RawRouteSpec,
    reaches_no_service: bool,
) -> Result<(), RouteConfigError> {
    let invalid = |reason: String| RouteConfigError::InvalidRouteAuthority {
        id: raw.id.clone(),
        reason,
    };
    if reaches_no_service && raw.required_caps.is_empty() {
        return Err(invalid(format!(
            "a `{}` route reaches no service, so it names what its caller must hold in \
             `required_caps` (for example `ryeos.serve.route.{}`)",
            raw.response.mode, raw.id
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    for capability in &raw.required_caps {
        if capability.trim().is_empty() || capability.trim() != capability {
            return Err(invalid(format!(
                "`required_caps` entry `{capability}` is not a capability name"
            )));
        }
        if !seen.insert(capability.as_str()) {
            return Err(invalid(format!(
                "`required_caps` lists `{capability}` more than once"
            )));
        }
    }
    Ok(())
}

/// Refuse a caller that does not hold every capability the route requires.
pub(crate) fn require_route_caps(
    authorizer: &Authorizer,
    route: &CompiledRoute,
    principal: &RoutePrincipal,
) -> Result<(), RouteDispatchError> {
    let required = &route.raw_response.required_caps;
    if required.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = required.iter().map(String::as_str).collect();
    crate::routes::caller_check::check_principal(
        authorizer,
        principal,
        &AuthorizationPolicy::require_all(&names),
        &Target::undeclared(),
    )
    .map(|_| ())
    .map_err(|refusal| RouteDispatchError::Structured {
        code: ROUTE_CAPABILITY_MISSING.to_owned(),
        status: 403,
        body: serde_json::json!({
            "code": ROUTE_CAPABILITY_MISSING,
            "error": format!("route `{}`: {refusal}", route.id),
            "required_caps": required,
        }),
        thread_id: None,
    })
}

#[cfg(test)]
#[path = "route_caps_tests.rs"]
mod tests;
