//! Whether a caller may execute one named item: its execute capability,
//! judged by the one check at a target the caller owns.
//!
//! A handler that offers, describes or launches an item by reference asks
//! here, so no handler judges a scope list of its own.

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer, canonical_cap};
use ryeos_runtime::grant_check::{CallerGrant, Target};

use crate::state::AppState;

/// Why a caller may not execute a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteRefRefusal {
    /// The reference does not parse as a canonical item reference.
    Invalid(String),
    /// The caller's grant does not hold `required` at a target it owns.
    Missing { required: String },
}

impl std::fmt::Display for ExecuteRefRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(error) => write!(f, "{error}"),
            Self::Missing { required } => write!(f, "missing required capability: {required}"),
        }
    }
}

/// The caller holding `grant` may execute `reference`: the grant holds
/// `ryeos.execute.<kind>.<id>` at the caller-owned target, judged by the one
/// check. An entry held only at another owner's scope does not count.
pub fn require_execute_ref(
    state: &AppState,
    grant: &CallerGrant,
    reference: &str,
) -> Result<(), ExecuteRefRefusal> {
    judge(&state.authorizer, grant, reference)
}

fn judge(
    authorizer: &Authorizer,
    grant: &CallerGrant,
    reference: &str,
) -> Result<(), ExecuteRefRefusal> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(reference)
        .map_err(|error| ExecuteRefRefusal::Invalid(error.to_string()))?;
    let required = canonical_cap(&canonical.kind, &canonical.bare_id, "execute");
    authorizer
        .check(
            grant,
            &AuthorizationPolicy::require(&required),
            &Target::caller_owned(Some(grant)),
        )
        .map_err(|_| ExecuteRefRefusal::Missing { required })?;
    Ok(())
}

#[cfg(test)]
#[path = "execute_ref_tests.rs"]
mod tests;
