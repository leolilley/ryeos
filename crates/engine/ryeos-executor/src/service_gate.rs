//! The service gate: the one authority check at `execute_service_verified`.
//!
//! The gate judges the caller's grant, as [`CallerGrant::at_gate`] builds it
//! from the context, against the service's required capabilities and the
//! owner of what the service acts on, through [`Authorizer::check`]. A
//! refusal of the grant is `ServiceCapDenied` (403) with the check's typed
//! reason; a refusal of the node's own (it could not work out the owner) is
//! `AuthorityUnavailable` (503).

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Proof, Refusal, Target};

use crate::dispatch_error::DispatchError;
use crate::executor::ExecutionContext;

/// What the service acts on. No service declares the owner of what it acts
/// on yet, so every service names none: a grant entry at scope any admits,
/// and one at scope own or for named owners does not.
pub(crate) fn target_of(_service: &ryeos_engine::contracts::VerifiedItem) -> Target {
    Target::undeclared()
}

/// Judge the context's caller for a service requiring `required_caps`.
pub(crate) fn judge(
    authorizer: &Authorizer,
    ctx: &ExecutionContext,
    service_ref: &str,
    required_caps: &[String],
    target: &Target,
) -> Result<Proof, DispatchError> {
    judge_grant(
        authorizer,
        ctx.caller_grant.as_ref(),
        &ctx.caller_scopes,
        service_ref,
        required_caps,
        target,
    )
}

/// [`judge`] over the context's two authority fields, so the gate's rule is
/// tested without an engine.
fn judge_grant(
    authorizer: &Authorizer,
    caller_grant: Option<&CallerGrant>,
    caller_scopes: &[String],
    service_ref: &str,
    required_caps: &[String],
    target: &Target,
) -> Result<Proof, DispatchError> {
    let policy = AuthorizationPolicy::require_all(
        &required_caps.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let grant = CallerGrant::at_gate(caller_grant, caller_scopes);
    authorizer
        .check(&grant, &policy, target)
        .map_err(|refusal| match refusal {
            Refusal::Grant(_) => DispatchError::ServiceCapDenied {
                service_ref: service_ref.to_owned(),
                required: required_caps.join(", "),
                caller_scopes: caller_scopes.to_vec(),
                reason_code: refusal.code(),
                reason: refusal.to_string(),
            },
            Refusal::Machine(machine) => DispatchError::AuthorityUnavailable {
                service_ref: service_ref.to_owned(),
                cause: machine.cause,
            },
        })
}

#[cfg(test)]
#[path = "service_gate_tests.rs"]
mod tests;
