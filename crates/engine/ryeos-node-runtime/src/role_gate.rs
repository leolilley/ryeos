//! The service gate's input from a grant's named roles, read live.
//!
//! Until the one authority check judges scope and resources, the gate reads
//! only capabilities given at scope any with nothing narrowing them. A
//! grant's direct capabilities give those through
//! [`GrantContent::gate_scopes`]; this module adds the same from each role
//! the grant names, read from its signed item at this check and never kept,
//! so a changed role changes the holder's next request. A role capability's
//! conditions are judged against the request's facts by
//! [`Condition::judge`](crate::condition::Condition::judge); one that is
//! unmet is withheld, with the reason kept so a refusal can name it. A named
//! role that cannot be read refuses the request with its typed code.

use ryeos_engine::engine::Engine;
use ryeos_engine::role_source::RoleSourceRefusal;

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

    /// The capabilities the gate reads from this role at scope any, each
    /// with whether the request's facts meet its conditions.
    pub fn gate_scopes<'a>(
        &'a self,
        facts: &'a RequestFacts,
    ) -> impl Iterator<Item = (&'a str, Result<(), ConditionUnmet>)> + 'a {
        self.capabilities
            .iter()
            .filter(|capability| capability.scope == GrantScope::Any)
            .map(move |capability| {
                (
                    capability.name.as_str(),
                    judge_all(&capability.conditions, facts),
                )
            })
    }
}

/// A role capability the gate does not read for this request, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    pub capability: String,
    pub role: String,
    pub unmet: ConditionUnmet,
}

/// What the gate reads for one request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateScopes {
    pub scopes: Vec<String>,
    pub withheld: Vec<Withheld>,
}

/// The gate's capabilities for a grant: its direct scope-any capabilities,
/// then each named role's whose conditions the request meets, read live,
/// without repeats.
pub fn gate_scopes_with_roles(
    grant: &GrantContent,
    engine: &Engine,
    node_fingerprint: &str,
    facts: &RequestFacts,
) -> Result<GateScopes, RoleRefusal> {
    gate_scopes_from(grant, facts, |name| {
        Role::read_live(engine, name, node_fingerprint)
    })
}

/// [`gate_scopes_with_roles`] with the role reader given, so the rule is
/// tested without a node.
pub fn gate_scopes_from(
    grant: &GrantContent,
    facts: &RequestFacts,
    mut read: impl FnMut(&str) -> Result<Role, RoleRefusal>,
) -> Result<GateScopes, RoleRefusal> {
    let mut gate = GateScopes {
        scopes: grant.gate_scopes(),
        withheld: Vec::new(),
    };
    for name in &grant.roles {
        let role = read(name)?;
        for (scope, judged) in role.gate_scopes(facts) {
            match judged {
                Ok(()) => {
                    if !gate.scopes.iter().any(|held| held == scope) {
                        gate.scopes.push(scope.to_owned());
                    }
                }
                Err(unmet) => gate.withheld.push(Withheld {
                    capability: scope.to_owned(),
                    role: name.clone(),
                    unmet,
                }),
            }
        }
    }
    gate.withheld
        .retain(|withheld| !gate.scopes.contains(&withheld.capability));
    Ok(gate)
}

#[cfg(test)]
#[path = "role_gate_tests.rs"]
mod tests;
