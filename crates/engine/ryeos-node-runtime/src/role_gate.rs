//! The service gate's input from a grant's named roles, read live.
//!
//! The one authority check reads a [`CallerGrant`]: every capability the
//! grant gives directly and through each role it names, with its scope. A
//! role is read from its signed item at this check and never kept, so a
//! changed role changes the holder's next request. A role capability's
//! conditions are judged against the request's facts by
//! [`Condition::judge`](crate::condition::Condition::judge) and the result
//! rides on its entry, so a refusal can name an unmet one. A named role that
//! cannot be read refuses the request with its typed code.

use ryeos_engine::engine::Engine;
use ryeos_engine::role_source::RoleSourceRefusal;

use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};
use ryeos_state::principal_id::PrincipalId;

use crate::condition::{ConditionUnmet, RequestFacts, judge_all};
use crate::grant_body::{GrantContent, GrantScope};
use crate::role::{Role, RoleFieldError};

/// A role a grant names that cannot be used at this check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoleRefusal {
    /// The role's item is missing, ambiguous, untrusted or unreadable.
    #[error("{0}")]
    Source(RoleSourceRefusal),
    /// The role's item is trusted but a field is malformed.
    #[error("role `{role}`: {error}")]
    Field { role: String, error: RoleFieldError },
}

impl RoleRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Source(refusal) => refusal.code(),
            Self::Field { error, .. } => error.code(),
        }
    }

    /// The role the refusal is about.
    pub fn role(&self) -> &str {
        match self {
            Self::Source(refusal) => refusal.role(),
            Self::Field { role, .. } => role,
        }
    }
}

impl Role {
    /// Read the role named `name` from its signed item now.
    pub fn read_live(
        engine: &Engine,
        name: &str,
        node_fingerprint: &str,
    ) -> Result<Self, RoleRefusal> {
        let source = engine
            .read_role(name, node_fingerprint)
            .map_err(RoleRefusal::Source)?;
        Self::parse(name, &source.body).map_err(|error| RoleRefusal::Field {
            role: name.to_owned(),
            error,
        })
    }

    /// Whether any capability of this role requires a custody fact.
    pub fn names_custody(&self) -> bool {
        self.capabilities
            .iter()
            .any(|capability| crate::condition::names_custody(&capability.conditions))
    }
}

/// The capability names the node's no-key role holds at a scope that reaches
/// every owner: what a keyless caller holds, read from the live role now.
pub fn no_key_holds(
    engine: &Engine,
    policy: &crate::node_policy::sections::caller_roles::CallerRolesPolicy,
    node_fingerprint: &str,
) -> Result<Vec<String>, RoleRefusal> {
    Ok(no_key_grant(engine, policy, node_fingerprint)?.unnarrowed_names())
}

/// What a caller with no key holds: the role the live `caller_roles` policy
/// names for it, read now, each capability at the role's scope. The anonymous
/// identity is no identity: it owns no record and no owner check names it, so
/// a scope-own entry reaches nothing and only scope any reaches a service that
/// acts on no owner's record. No other fact is known of such a caller, so a
/// condition is judged on none.
pub fn no_key_grant(
    engine: &Engine,
    policy: &crate::node_policy::sections::caller_roles::CallerRolesPolicy,
    node_fingerprint: &str,
) -> Result<ryeos_runtime::grant_check::CallerGrant, RoleRefusal> {
    let role = Role::read_live(engine, &policy.no_key, node_fingerprint)?;
    Ok(keyless_grant_of(&policy.no_key, &role))
}

/// The grant of a caller that carries no key and holds the role `name`:
/// no identity, the role's entries judged on no request facts. Product code
/// reaches it only through [`no_key_grant`], which reads the role the live
/// policy names.
fn keyless_grant_of(name: &str, role: &Role) -> CallerGrant {
    CallerGrant {
        identity: None,
        entries: role_entries(name, role, &RequestFacts::default()).collect(),
    }
}

/// The entries `role`, named `name`, gives a grant that names it.
fn role_entries<'a>(
    name: &'a str,
    role: &'a Role,
    facts: &'a RequestFacts,
) -> impl Iterator<Item = GrantEntry> + 'a {
    role.capabilities.iter().map(move |capability| GrantEntry {
        capability: capability.name.clone(),
        scope: capability.scope.for_check(),
        resources: None,
        conditions: judged(judge_all(&capability.conditions, facts)),
        source: EntrySource::Role {
            name: name.to_owned(),
        },
    })
}

/// [`keyless_grant_of`] for a test fixture that holds a shipped role's item
/// without an engine that installs it.
#[cfg(any(test, feature = "test-support"))]
pub fn keyless_grant_for_test(name: &str, role: &Role) -> CallerGrant {
    keyless_grant_of(name, role)
}

/// The refusal for a `caller_roles` field naming a role the node does not
/// install, or one whose item does not read.
pub const CALLER_ROLE_UNKNOWN: &str = "caller_role_unknown";

/// Every role the node's `caller_roles` policy names, read now: a role a
/// field names that the node does not install, or whose item does not read,
/// is refused `caller_role_unknown`, naming the field and the role, so a node
/// never runs with a caller role it cannot judge.
pub fn require_caller_roles_installed(
    engine: &Engine,
    policy: &crate::node_policy::sections::caller_roles::CallerRolesPolicy,
    node_fingerprint: &str,
) -> anyhow::Result<()> {
    for (field, name) in policy.named_roles() {
        Role::read_live(engine, name, node_fingerprint).map_err(|refusal| {
            anyhow::anyhow!(
                "{CALLER_ROLE_UNKNOWN}: node caller_roles policy `{field}` names role \
                 `{name}`, which this node cannot read: {}: {refusal}",
                refusal.code()
            )
        })?;
    }
    Ok(())
}

impl GrantScope {
    /// The scope as the one authority check reads it.
    pub fn for_check(&self) -> Scope {
        match self {
            Self::Any => Scope::Any,
            Self::Own => Scope::Own,
            Self::NamedOwners(owners) => Scope::NamedOwners(owners.clone()),
        }
    }
}

fn judged(result: Result<(), ConditionUnmet>) -> Judged {
    match result {
        Ok(()) => Judged::Met,
        Err(unmet) => Judged::Unmet {
            fact: unmet.fact.to_owned(),
            wanted: unmet.wanted,
            found: unmet.found,
        },
    }
}

/// The caller's grant as the one check reads it, with each role the grant
/// names read live from its signed item.
pub fn caller_grant_with_roles(
    grant: &GrantContent,
    engine: &Engine,
    node_fingerprint: &str,
    identity: Option<PrincipalId>,
    facts: &RequestFacts,
) -> Result<CallerGrant, RoleRefusal> {
    caller_grant_from(grant, identity, facts, |name| {
        Role::read_live(engine, name, node_fingerprint)
    })
}

/// [`caller_grant_with_roles`] with the role reader given, so the rule is
/// tested without a node. Every direct capability becomes an entry with its
/// scope and resources (the grant's own conditions were judged at admission,
/// which refuses the request when one is unmet); every capability of every
/// named role becomes an entry with its scope and its conditions judged
/// against the request's facts. Nothing is dropped: an entry whose
/// condition is unmet stays, so the check can name the condition.
pub fn caller_grant_from(
    grant: &GrantContent,
    identity: Option<PrincipalId>,
    facts: &RequestFacts,
    mut read: impl FnMut(&str) -> Result<Role, RoleRefusal>,
) -> Result<CallerGrant, RoleRefusal> {
    let mut entries: Vec<GrantEntry> = grant
        .capabilities
        .iter()
        .map(|capability| GrantEntry {
            capability: capability.name.clone(),
            scope: capability.scope.for_check(),
            resources: capability.resources.clone(),
            conditions: judged(judge_all(&capability.conditions, facts)),
            source: EntrySource::Direct,
        })
        .collect();
    for name in &grant.roles {
        let role = read(name)?;
        entries.extend(role_entries(name, &role, facts));
    }
    Ok(CallerGrant { identity, entries })
}

#[cfg(test)]
#[path = "role_gate_tests.rs"]
mod tests;
