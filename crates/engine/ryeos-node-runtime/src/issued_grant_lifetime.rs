//! The longest grant a holder may issue, read from the roles that give the
//! issuing capability. One named limit of a role, declared by the services
//! that issue grants; there is no default and no table by key class.

use crate::grant_body::GrantScope;
use crate::grant_file::{GrantExpiry, GrantLifetimeError};
use crate::role::Role;

/// The named role limit: the longest lifetime, in seconds, of a grant a
/// holder of the role issues.
pub const ISSUED_GRANT_LIFETIME_LIMIT: &str = "issued_grant_lifetime_secs";

/// The named role limit: how many live grants a holder of the role may have
/// issued at once. Absent in a role, it bounds nothing.
pub const ISSUED_GRANTS_CAP_LIMIT: &str = "issued_grants_cap";

/// The longest grant a caller may issue, and the role that gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedGrantLimit {
    pub secs: u64,
    pub role: String,
    /// How many live grants the holder may have issued at once: the largest
    /// `issued_grants_cap` among the roles that give it the capability, with
    /// the role that carries it. `None` when any such role declares none.
    pub grants_cap: Option<(u64, String)>,
}

/// No role of the caller's grant that gives the issuing capability sets the
/// limit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "issued_grant_lifetime_limit_missing: no role of the caller's grant that gives {capability} \
     declares `{ISSUED_GRANT_LIFETIME_LIMIT}`; the node's owner sets it in the role"
)]
pub struct IssuedGrantLimitMissing {
    pub capability: String,
}

/// The limit of the roles that give the caller `capability` at scope any, or
/// at `needed` when the act reaches no further (a key added to oneself is
/// scope own): the largest `issued_grant_lifetime_secs` among them, with the
/// role that carries it. A direct grant entry carries no limit.
pub fn issued_grant_limit(
    roles: &[Role],
    capability: &str,
    needed: &GrantScope,
) -> Result<IssuedGrantLimit, IssuedGrantLimitMissing> {
    let giving = || {
        roles.iter().filter(|role| {
            role.capabilities.iter().any(|entry| {
                (entry.scope == GrantScope::Any || entry.scope == *needed)
                    && ryeos_state::capability::grant_matches(&entry.name, capability)
            })
        })
    };
    // The best of the holder's roles: one that gives the capability with no
    // cap leaves the holder uncapped; otherwise the largest cap among them.
    let grants_cap = if giving().any(|role| !role.limits.contains_key(ISSUED_GRANTS_CAP_LIMIT)) {
        None
    } else {
        giving()
            .filter_map(|role| {
                role.limits
                    .get(ISSUED_GRANTS_CAP_LIMIT)
                    .map(|cap| (*cap, role.name.clone()))
            })
            .max_by_key(|(cap, _)| *cap)
    };
    giving()
        .filter_map(|role| {
            role.limits
                .get(ISSUED_GRANT_LIFETIME_LIMIT)
                .map(|secs| IssuedGrantLimit {
                    secs: *secs,
                    role: role.name.clone(),
                    grants_cap: grants_cap.clone(),
                })
        })
        .max_by_key(|limit| limit.secs)
        .ok_or_else(|| IssuedGrantLimitMissing {
            capability: capability.to_owned(),
        })
}

/// The expiry of a grant issued at `now` for `requested_secs`, or for the
/// limit when none is asked. Zero and over-limit requests are refused.
pub fn expiry_within(
    limit: &IssuedGrantLimit,
    requested_secs: Option<u64>,
    now: u64,
) -> Result<GrantExpiry, GrantLifetimeError> {
    let lifetime_secs = requested_secs.unwrap_or(limit.secs);
    if lifetime_secs == 0 {
        return Err(GrantLifetimeError::Zero);
    }
    if lifetime_secs > limit.secs {
        return Err(GrantLifetimeError::ExceedsRoleLimit {
            requested_secs: lifetime_secs,
            maximum_secs: limit.secs,
            role: limit.role.clone(),
        });
    }
    Ok(GrantExpiry::At(now.saturating_add(lifetime_secs)))
}

/// Why a grant issued on a stopped node, where no role is read, cannot be
/// given the lifetime asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatedLifetimeError {
    #[error(
        "offline_grant_lifetime_required: a grant issued on a stopped node must state its \
         lifetime in seconds (`lifetime_secs`); there is no default"
    )]
    Required,
    #[error("a grant lifetime must be at least one second")]
    Zero,
    #[error(
        "offline_grant_lifetime_beyond_signer: {requested_secs} seconds would end after the \
         signer's own grant, which ends at unix time {signer_ends_at}; state a shorter lifetime"
    )]
    BeyondSigner {
        requested_secs: u64,
        signer_ends_at: u64,
    },
}

impl StatedLifetimeError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Required => "offline_grant_lifetime_required",
            Self::Zero => "grant_lifetime_invalid",
            Self::BeyondSigner { .. } => "offline_grant_lifetime_beyond_signer",
        }
    }
}

/// The expiry of a grant issued on a stopped node at `now`: the lifetime the
/// request states, ending no later than the signer's own grant when that
/// grant has an end. A signer whose grant has none leaves the stated
/// lifetime as the only bound. No role is read and no number is chosen here.
pub fn expiry_stated(
    stated_secs: Option<u64>,
    signer_expiry: GrantExpiry,
    now: u64,
) -> Result<GrantExpiry, StatedLifetimeError> {
    let lifetime_secs = stated_secs.ok_or(StatedLifetimeError::Required)?;
    if lifetime_secs == 0 {
        return Err(StatedLifetimeError::Zero);
    }
    let ends_at = now.saturating_add(lifetime_secs);
    if let GrantExpiry::At(signer_ends_at) = signer_expiry
        && ends_at > signer_ends_at
    {
        return Err(StatedLifetimeError::BeyondSigner {
            requested_secs: lifetime_secs,
            signer_ends_at,
        });
    }
    Ok(GrantExpiry::At(ends_at))
}

#[cfg(test)]
#[path = "issued_grant_lifetime_tests.rs"]
mod tests;
