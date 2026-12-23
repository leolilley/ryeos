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
        Self::read_through(name, |role| {
            engine
                .read_role(role, node_fingerprint)
                .map(|source| source.body)
        })
    }

    /// [`Role::read_live`] over any reader of a role's body.
    pub(crate) fn read_through(
        name: &str,
        read: impl Fn(&str) -> Result<serde_yaml::Value, RoleSourceRefusal>,
    ) -> Result<Self, RoleRefusal> {
        let body = read(name).map_err(RoleRefusal::Source)?;
        let role = Self::parse(name, &body).map_err(|error| RoleRefusal::Field {
            role: name.to_owned(),
            error,
        })?;
        // A named leaver role must exist and must not name one of its own, so
        // leaver roles never chain.
        if let crate::role::LeaverRole::Named(leaver) = &role.leaver_role {
            let field = |reason: String| RoleRefusal::Field {
                role: name.to_owned(),
                error: RoleFieldError::new("leaver_role", reason),
            };
            let body = read(leaver).map_err(|refused| {
                field(format!("names `{leaver}`, which cannot be read: {refused}"))
            })?;
            let leaver_role = Self::parse(leaver, &body).map_err(|error| RoleRefusal::Field {
                role: leaver.clone(),
                error,
            })?;
            if leaver_role.leaver_role != crate::role::LeaverRole::None {
                return Err(field(format!(
                    "names `{leaver}`, which names a leaver role of its own"
                )));
            }
        }
        Ok(role)
    }

    /// Whether any capability of this role requires a custody fact.
    pub fn names_custody(&self) -> bool {
        self.capabilities
            .iter()
            .any(|capability| crate::condition::names_custody(&capability.conditions))
    }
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
        entries.extend(role.capabilities.iter().map(|capability| GrantEntry {
            capability: capability.name.clone(),
            scope: capability.scope.for_check(),
            resources: None,
            conditions: judged(judge_all(&capability.conditions, facts)),
            source: EntrySource::Role { name: name.clone() },
        }));
    }
    Ok(CallerGrant { identity, entries })
}

#[cfg(test)]
#[path = "role_gate_tests.rs"]
mod tests;
