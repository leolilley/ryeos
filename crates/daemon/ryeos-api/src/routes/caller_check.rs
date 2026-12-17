//! The one capability question a route asks of a caller before it hands the
//! request on: the caller's whole grant, judged by the one check against the
//! target the act is about. A scope-own grant reaches here the same way a
//! scope-any one does, so no route turns away a key the gate would admit.

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Owner, Proof, Refusal, Target};

/// What launching an item acts on: a new thread owned by the caller's own
/// identity. A caller whose grant names no identity acts on no declared owner,
/// so only a scope-any entry reaches it.
pub(crate) fn launch_target(grant: Option<&CallerGrant>) -> Target {
    Target {
        owner: grant
            .and_then(|grant| grant.identity.clone())
            .map_or(Owner::NoneDeclared, Owner::Known),
        resource: None,
    }
}

/// Judge the caller for `policy` at `target`. `scopes` is the caller's
/// scope-any capability names and `grant` the grant behind them, when the
/// request's key acts on this node in its own right.
pub(crate) fn check_caller(
    authorizer: &Authorizer,
    grant: Option<&CallerGrant>,
    scopes: &[String],
    policy: &AuthorizationPolicy,
    target: &Target,
) -> Result<Proof, Refusal> {
    authorizer.check(&CallerGrant::at_gate(grant, scopes), policy, target)
}

/// [`check_caller`] for a route principal: its scopes and the grant its
/// request was admitted with.
pub(crate) fn check_principal(
    authorizer: &Authorizer,
    principal: &crate::routes::invocation::RoutePrincipal,
    policy: &AuthorizationPolicy,
    target: &Target,
) -> Result<Proof, Refusal> {
    let context = principal.handler_context();
    check_caller(
        authorizer,
        context.caller_grant.as_ref(),
        &principal.scopes,
        policy,
        target,
    )
}

/// [`launch_target`] for a route principal.
pub(crate) fn principal_launch_target(
    principal: &crate::routes::invocation::RoutePrincipal,
) -> Target {
    launch_target(principal.handler_context().caller_grant.as_ref())
}
