//! Who a compiled binding is for.

use serde::{Deserialize, Serialize};

/// The principal a binding was compiled for. `Absent` is the anonymous caller
/// of a request with no key: a binding for it names no principal, and nothing
/// reads one out of it. It is not a missing value to be filled in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Principal {
    Named(String),
    Absent,
}

/// A reader asked for the principal of a binding that has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingHasNoPrincipal;

impl std::fmt::Display for BindingHasNoPrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: this binding was compiled for a caller with no key",
            Self::CODE
        )
    }
}

impl std::error::Error for BindingHasNoPrincipal {}

impl From<BindingHasNoPrincipal> for ryeos_api::handler_error::HandlerError {
    fn from(refusal: BindingHasNoPrincipal) -> Self {
        Self::Structured {
            code: BindingHasNoPrincipal::CODE.to_owned(),
            status: 403,
            body: serde_json::json!({
                "error": refusal.to_string(),
                "error_code": BindingHasNoPrincipal::CODE,
            }),
        }
    }
}

impl BindingHasNoPrincipal {
    /// The typed code a refusal carries.
    pub const CODE: &'static str = "binding_has_no_principal";
}

impl Principal {
    /// The named principal, or the typed refusal when there is none. Every
    /// reader of a binding's principal goes through here, so none of them can
    /// default an absent one.
    pub fn named(&self) -> Result<&str, BindingHasNoPrincipal> {
        match self {
            Self::Named(id) => Ok(id),
            Self::Absent => Err(BindingHasNoPrincipal),
        }
    }
}
