//! The one decision the service gate makes about a call.
//!
//! A service item states two things about who may reach it: the capabilities
//! its caller's grant must hold, and whether the call must itself be the act
//! of the person it acts for. [`decide`] judges both, the fresh act first and
//! then the one capability check, and is the only place either is judged: the
//! executor's gate and the test-support helper that calls a handler as the gate
//! would both call it, so a test cannot pass a call the gate would refuse.

use std::collections::HashMap;

use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{CallerGrant, Proof, Refusal, Target};
use serde_json::Value;

use crate::service_registry::{extract_exact_grant, extract_requires_fresh_act};

/// What a service item states about its callers, read from its own fields by
/// the one parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateTerms {
    pub required_caps: Vec<String>,
    pub exact: bool,
    /// The capabilities among `required_caps` the item's `capability_by_value`
    /// clause declares must be named, each with the refusal code it states.
    pub named: Vec<crate::service_capability_clause::Added>,
    pub requires_fresh_act: bool,
}

impl GateTerms {
    pub fn from_item(
        required_caps: Vec<String>,
        metadata_extra: &HashMap<String, Value>,
    ) -> anyhow::Result<Self> {
        let named = crate::service_capability_clause::extract_capability_by_value(metadata_extra)
            .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))?
            .map(|clause| clause.named())
            .unwrap_or_default()
            .into_iter()
            .filter(|added| required_caps.contains(&added.capability))
            .collect();
        Ok(Self {
            required_caps,
            exact: extract_exact_grant(metadata_extra)?,
            named,
            requires_fresh_act: extract_requires_fresh_act(metadata_extra)?,
        })
    }
}

/// Why the gate turned a call away.
#[derive(Debug)]
pub enum GateRefusal {
    /// The service must be the person's own act and the call is not one.
    NotFresh,
    /// The caller's grant does not meet the capabilities the service requires.
    Check(Refusal),
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFresh => write!(
                f,
                "{}: the service is only the person's own signed request",
                crate::service_registry::FRESH_REQUEST_REQUIRED
            ),
            Self::Check(refusal) => write!(f, "{refusal}"),
        }
    }
}

/// Judge one call against one target: the fresh act first, then the check of
/// `grant` against the item's capabilities.
pub fn decide(
    authorizer: &Authorizer,
    grant: &CallerGrant,
    fresh_act: bool,
    terms: &GateTerms,
    target: &Target,
) -> Result<Proof, GateRefusal> {
    if terms.requires_fresh_act && !fresh_act {
        return Err(GateRefusal::NotFresh);
    }
    let needed = terms
        .required_caps
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let named = terms
        .named
        .iter()
        .map(|added| added.capability.as_str())
        .collect::<Vec<_>>();
    let policy = if terms.exact {
        AuthorizationPolicy::require_all_exact(&needed)
    } else {
        AuthorizationPolicy::require_all_marking(&needed, &named)
    };
    authorizer
        .check(grant, &policy, target)
        .map_err(GateRefusal::Check)
}
