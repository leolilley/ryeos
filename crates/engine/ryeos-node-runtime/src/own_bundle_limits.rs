//! What a person may hold as their own bundles, read from the roles that give
//! the own-space install. Two named limits of a role, declared by the install
//! that reads them; there is no default, and zero means zero. The node's total
//! over every person is node policy, not a role field.

use crate::grant_body::GrantScope;
use crate::role::Role;

/// The named role limit: how many own bundles a holder of the role may keep.
pub const OWN_BUNDLES_MAX_COUNT_LIMIT: &str = "own_bundles_max_count";

/// The named role limit: the bytes of one holder's own bundle directory.
pub const OWN_BUNDLES_MAX_BYTES_LIMIT: &str = "own_bundles_max_bytes";

/// The limits of a holder of the install capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnBundleLimits {
    pub max_count: u64,
    pub max_bytes: u64,
    /// The role that carried the larger of the two; for the refusal's text.
    pub role: String,
}

/// No role of the caller's grant that gives the install capability sets both
/// limits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "own_bundle_limits_missing: no role of the caller's grant that gives {capability} declares \
     `{OWN_BUNDLES_MAX_COUNT_LIMIT}` and `{OWN_BUNDLES_MAX_BYTES_LIMIT}`; the node's owner sets them in the role"
)]
pub struct OwnBundleLimitsMissing {
    pub capability: String,
}

/// The limits of the roles that give the caller `capability` at scope own or
/// any: the largest of each among the roles that declare both. A direct grant
/// entry carries no limit.
pub fn own_bundle_limits(
    roles: &[Role],
    capability: &str,
) -> Result<OwnBundleLimits, OwnBundleLimitsMissing> {
    let declared: Vec<(&Role, u64, u64)> = roles
        .iter()
        .filter(|role| {
            role.capabilities.iter().any(|entry| {
                (entry.scope == GrantScope::Any || entry.scope == GrantScope::Own)
                    && ryeos_state::capability::grant_matches(&entry.name, capability)
            })
        })
        .filter_map(|role| {
            Some((
                role,
                *role.limits.get(OWN_BUNDLES_MAX_COUNT_LIMIT)?,
                *role.limits.get(OWN_BUNDLES_MAX_BYTES_LIMIT)?,
            ))
        })
        .collect();
    let missing = || OwnBundleLimitsMissing {
        capability: capability.to_owned(),
    };
    let max_count = declared
        .iter()
        .map(|entry| entry.1)
        .max()
        .ok_or_else(missing)?;
    let max_bytes = declared
        .iter()
        .map(|entry| entry.2)
        .max()
        .ok_or_else(missing)?;
    let role = declared
        .iter()
        .max_by_key(|entry| (entry.1, entry.2))
        .map(|entry| entry.0.name.clone())
        .ok_or_else(missing)?;
    Ok(OwnBundleLimits {
        max_count,
        max_bytes,
        role,
    })
}

#[cfg(test)]
mod tests;
