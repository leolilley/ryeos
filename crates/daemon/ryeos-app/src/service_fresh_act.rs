//! A service item's `requires_fresh_act` field: whether the service may be
//! reached only by a call that is itself the act of the person it acts for.
//!
//! The field is required on every service item and has no default. A service
//! that declares `true` is refused with [`FRESH_REQUEST_REQUIRED`] when the
//! call carries no fresh act (see `HandlerContext::is_fresh_act`): a run's
//! callback, a detached child and a followed child never do. The field says
//! nothing about what the handler writes (`issues_authority` does that).

use std::collections::HashMap;

use serde_json::Value;

/// Code of the refusal a service that requires a fresh act answers with.
pub const FRESH_REQUEST_REQUIRED: &str = "fresh_request_required";

/// A refusal of a service item's `requires_fresh_act` field. There is no
/// default: an item that omits or misspells it is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequiresFreshActRefusal {
    Missing,
    Invalid,
}

impl RequiresFreshActRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "service_requires_fresh_act_missing",
            Self::Invalid => "service_requires_fresh_act_invalid",
        }
    }
}

impl std::fmt::Display for RequiresFreshActRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "service item must declare `requires_fresh_act: true | false`"
            ),
            Self::Invalid => write!(f, "service field 'requires_fresh_act' must be a boolean"),
        }
    }
}

impl std::error::Error for RequiresFreshActRefusal {}

/// Whether the service must be reached by the person's own act. Absent values
/// are refused.
pub fn extract_requires_fresh_act(
    metadata_extra: &HashMap<String, Value>,
) -> Result<bool, RequiresFreshActRefusal> {
    match metadata_extra.get("requires_fresh_act") {
        None | Some(Value::Null) => Err(RequiresFreshActRefusal::Missing),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(RequiresFreshActRefusal::Invalid),
    }
}

#[cfg(test)]
#[path = "service_fresh_act_tests.rs"]
mod tests;
