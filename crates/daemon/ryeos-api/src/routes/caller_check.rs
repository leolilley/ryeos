//! The one capability question a route asks of a caller before it hands the
//! request on: the caller's whole grant, judged by the one check against the
//! target the act is about. A scope-own grant reaches here the same way a
//! scope-any one does, so no route turns away a key the gate would admit.

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, GrantRefusalReason, Proof, Refusal, Target};

/// What launching an item acts on: a new thread owned by the caller's own
/// identity. A caller whose grant names no identity acts on no declared owner,
/// so only a scope-any entry reaches it.
pub(crate) fn launch_target(grant: Option<&CallerGrant>) -> Target {
    Target::caller_owned(grant)
}

/// Judge the caller at the head of a launch of an item of `kind`. A launched
/// item acts on a new thread owned by the caller, so it is judged there. A
/// service call is judged again by the service gate at the owner and record
/// its item declares, so the head asks only that the caller holds the
/// capability at a scope that reaches some owner: a named-owners holder whose
/// list leaves out its own identity, or an entry narrowed to some records,
/// is not refused before the gate has read what the call names.
pub(crate) fn check_launch_head(
    authorizer: &Authorizer,
    grant: Option<&CallerGrant>,
    scopes: &[String],
    kind: &str,
    policy: &AuthorizationPolicy,
) -> Result<(), Refusal> {
    if kind != "service" {
        return check_caller(authorizer, grant, scopes, policy, &launch_target(grant)).map(|_| ());
    }
    match check_caller(authorizer, grant, scopes, policy, &Target::reachable()) {
        Ok(_) => Ok(()),
        Err(Refusal::Grant(refusal))
            if matches!(refusal.reason, GrantRefusalReason::ResourceOutside { .. }) =>
        {
            Ok(())
        }
        Err(refusal) => Err(refusal),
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

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_runtime::grant_check::{EntrySource, GrantEntry, Judged, Scope};
    use ryeos_state::principal_id::PrincipalId;

    const LIST: &str = "ryeos.execute.service.threads/list";

    fn pid(digit: char) -> PrincipalId {
        format!("pid:v1:{}", digit.to_string().repeat(64))
            .parse()
            .unwrap()
    }

    fn holding(
        identity: Option<PrincipalId>,
        scope: Scope,
        resources: Option<Vec<String>>,
    ) -> CallerGrant {
        CallerGrant {
            identity,
            entries: vec![GrantEntry {
                capability: LIST.to_owned(),
                scope,
                resources,
                conditions: Judged::Met,
                source: EntrySource::Direct,
            }],
        }
    }

    fn head(grant: &CallerGrant, kind: &str) -> Result<(), Refusal> {
        check_launch_head(
            &Authorizer::new(),
            Some(grant),
            &[],
            kind,
            &AuthorizationPolicy::require(LIST),
        )
    }

    #[test]
    fn a_service_call_is_not_judged_at_the_callers_own_thread() {
        // Names another owner and not its own identity.
        let named = holding(Some(pid('b')), Scope::NamedOwners(vec![pid('a')]), None);
        assert!(head(&named, "service").is_ok());
        // Narrowed to one record: the gate judges the record the call names.
        let narrowed = holding(Some(pid('b')), Scope::Any, Some(vec!["T-1".to_owned()]));
        assert!(head(&narrowed, "service").is_ok());
        assert!(head(&holding(Some(pid('b')), Scope::Own, None), "service").is_ok());

        let nothing = CallerGrant {
            identity: Some(pid('b')),
            entries: Vec::new(),
        };
        assert!(head(&nothing, "service").is_err());
        assert!(head(&holding(None, Scope::Own, None), "service").is_err());
    }

    #[test]
    fn a_launched_item_is_judged_at_the_new_thread_the_caller_owns() {
        let named = holding(Some(pid('b')), Scope::NamedOwners(vec![pid('a')]), None);
        assert!(head(&named, "directive").is_err());
        assert!(head(&holding(Some(pid('b')), Scope::Own, None), "directive").is_ok());
    }
}
