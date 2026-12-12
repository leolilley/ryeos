//! The service gate's input from a grant's named roles, read live.
//!
//! Until the one authority check judges scope, resources and conditions, the
//! gate reads only capabilities given at scope any with nothing narrowing
//! them. A grant's direct capabilities give those through
//! [`GrantContent::gate_scopes`]; this module adds the same from each role
//! the grant names, read from its signed item at this check and never kept,
//! so a changed role changes the holder's next request. A named role that
//! cannot be read refuses the request with its typed code.

use ryeos_engine::engine::Engine;
use ryeos_engine::role_source::RoleSourceRefusal;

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

    /// The capabilities the gate reads from this role: scope any and no
    /// conditions.
    pub fn gate_scopes(&self) -> impl Iterator<Item = &str> {
        self.capabilities
            .iter()
            .filter(|capability| {
                capability.scope == GrantScope::Any && capability.conditions.is_empty()
            })
            .map(|capability| capability.name.as_str())
    }
}

/// The gate's capabilities for a grant: its direct scope-any capabilities,
/// then each named role's, read live, without repeats.
pub fn gate_scopes_with_roles(
    grant: &GrantContent,
    engine: &Engine,
    node_fingerprint: &str,
) -> Result<Vec<String>, RoleRefusal> {
    gate_scopes_from(grant, |name| {
        Role::read_live(engine, name, node_fingerprint)
    })
}

/// [`gate_scopes_with_roles`] with the role reader given, so the rule is
/// tested without a node.
pub fn gate_scopes_from(
    grant: &GrantContent,
    mut read: impl FnMut(&str) -> Result<Role, RoleRefusal>,
) -> Result<Vec<String>, RoleRefusal> {
    let mut scopes = grant.gate_scopes();
    for name in &grant.roles {
        let role = read(name)?;
        for scope in role.gate_scopes() {
            if !scopes.iter().any(|held| held == scope) {
                scopes.push(scope.to_owned());
            }
        }
    }
    Ok(scopes)
}

#[cfg(test)]
#[path = "role_gate_tests.rs"]
mod tests;
