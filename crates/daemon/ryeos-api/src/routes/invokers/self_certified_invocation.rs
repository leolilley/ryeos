//! Auth invoker for the `ryeos_signed_self_certified` verifier.
//!
//! The one verifier that admits a request signed by a key that holds no grant.
//! The key is the one the request body names, and the signature, freshness and
//! nonce checks are the ordinary signed-request checks
//! (`crate::auth::verify_self_certified_request`). The verifier confers no
//! scope: the principal it produces holds none, and the service behind the
//! route judges eligibility and writes any grant itself.
//!
//! It is usable by exactly two routes, the self-enrolment and the
//! self-enrolment renewal routes. Compiling it for any other route is a route
//! configuration error, and a request is refused unless it arrives on that
//! route's own path, so no other route can admit a grantless key.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::route_error::{RouteConfigError, RouteDispatchError};
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteInvocationContext, RouteInvocationContract,
    RouteInvocationOutput, RouteInvocationResult, RoutePrincipal,
};

/// The name a route's `auth` field uses for this verifier.
pub const SELF_CERTIFIED_AUTH: &str = "ryeos_signed_self_certified";

/// Route id and path of the self-enrolment route.
pub const SELF_ENROL_ROUTE: (&str, &str) = ("identity/self-enrol", "/identity/self-enrol");
/// Route id and path of the self-enrolment renewal route.
pub const SELF_ENROL_RENEW_ROUTE: (&str, &str) =
    ("identity/self-enrol/renew", "/identity/self-enrol/renew");

pub struct CompiledSelfCertifiedVerifier {
    path: &'static str,
}

static SELF_CERTIFIED_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Principal,
    principal: PrincipalPolicy::Forbidden,
};

impl CompiledSelfCertifiedVerifier {
    /// Compile the verifier for `route_id`, which must be one of the two
    /// self-enrolment routes.
    pub fn for_route(route_id: &str) -> Result<Self, RouteConfigError> {
        [SELF_ENROL_ROUTE, SELF_ENROL_RENEW_ROUTE]
            .into_iter()
            .find(|(id, _)| *id == route_id)
            .map(|(_, path)| Self { path })
            .ok_or_else(|| RouteConfigError::InvalidSourceConfig {
                id: route_id.into(),
                src: SELF_CERTIFIED_AUTH.into(),
                reason: format!(
                    "`{SELF_CERTIFIED_AUTH}` admits a key with no grant and is usable only by the \
                     `{}` and `{}` routes",
                    SELF_ENROL_ROUTE.0, SELF_ENROL_RENEW_ROUTE.0
                ),
            })
    }
}

pub(crate) struct SelfCertifiedAuthFactory;

impl super::AuthVerifierFactory for SelfCertifiedAuthFactory {
    fn compile(
        &self,
        _auth_config: Option<&serde_json::Value>,
        route_id: &str,
    ) -> Result<Arc<dyn CompiledRouteInvocation>, RouteConfigError> {
        Ok(Arc::new(CompiledSelfCertifiedVerifier::for_route(
            route_id,
        )?))
    }
}

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledSelfCertifiedVerifier {
    fn contract(&self) -> &'static RouteInvocationContract {
        &SELF_CERTIFIED_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        if ctx.uri.path() != self.path {
            return Err(RouteDispatchError::Unauthorized);
        }
        let verified = crate::auth::verify_self_certified_request(
            &ctx.state,
            ctx.method.as_str(),
            &ctx.uri,
            &ctx.headers,
            &ctx.body_raw,
        )
        .map_err(|error| {
            tracing::warn!(
                route_id = %ctx.route_id,
                error = %error,
                "ryeos_signed_self_certified verification failed"
            );
            RouteDispatchError::Unauthorized
        })?;
        let metadata = BTreeMap::from([(
            crate::routes::invocation::SIGNED_REQUEST_DIGEST_METADATA_KEY.to_owned(),
            verified.request_digest,
        )]);
        Ok(RouteInvocationResult::Principal(RoutePrincipal {
            id: format!("fp:{}", verified.fingerprint),
            scopes: Vec::new(),
            verifier_key: SELF_CERTIFIED_AUTH,
            verified: true,
            authorized_key_class: None,
            authenticated_origin_site_id: None,
            authenticated_grant_authority: None,
            minted_session_grant: None,
            source_address: None,
            metadata,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_self_enrolment_routes_compile_the_verifier() {
        assert!(CompiledSelfCertifiedVerifier::for_route(SELF_ENROL_ROUTE.0).is_ok());
        assert!(CompiledSelfCertifiedVerifier::for_route(SELF_ENROL_RENEW_ROUTE.0).is_ok());
        for other in ["core/authorize-key", "execute", "admission/claim", ""] {
            assert!(
                CompiledSelfCertifiedVerifier::for_route(other).is_err(),
                "{other} must not admit a key with no grant"
            );
        }
    }
}
