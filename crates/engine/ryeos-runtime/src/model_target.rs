//! The checks a model target must pass, shared by every reader of a `model`
//! block so that the launch and the options read refuse the same blocks with
//! the same codes. A refusal is a fixed code plus a message; the launch maps it
//! into its own preparation error and the options read shows the code.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A refused model target: a stable code and a human message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelTargetRefusal {
    pub code: &'static str,
    pub message: String,
}

/// Provider-neutral reasoning policy authored on a signed model directive.
/// Absence preserves the provider descriptor's existing request shape.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReasoningConfig {
    pub mode: ReasoningMode,
    #[serde(default)]
    pub effort: Option<String>,
    /// A binding-level ceiling: the highest effort this binding may run at,
    /// by the provider's declared `order`. It is judged at admission and then
    /// stripped, so it never enters a sealed snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effort: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReasoningMode {
    ProviderDefault,
    Enabled,
    Disabled,
}

/// Parse the `reasoning` value of a `model` block strictly: an unknown key or
/// a malformed value is refused with the launch's `model_target_invalid`.
pub fn parse_reasoning(value: &Value) -> Result<ReasoningConfig, ModelTargetRefusal> {
    serde_json::from_value(value.clone()).map_err(|error| ModelTargetRefusal {
        code: "model_target_invalid",
        message: format!("invalid model.reasoning: {error}"),
    })
}

pub fn validate_nonempty(field: &str, value: &str) -> Result<(), ModelTargetRefusal> {
    if value.trim().is_empty() {
        return Err(ModelTargetRefusal {
            code: "model_target_invalid",
            message: format!("{field} cannot be empty"),
        });
    }
    Ok(())
}

pub fn validate_model_name(field: &str, value: &str) -> Result<(), ModelTargetRefusal> {
    if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(ModelTargetRefusal {
            code: "model_target_invalid",
            message: format!("{field} must be 1-256 bytes without control characters"),
        });
    }
    Ok(())
}

pub fn validate_context_window(value: u64) -> Result<(), ModelTargetRefusal> {
    if value == 0 || value > i64::MAX as u64 {
        return Err(ModelTargetRefusal {
            code: "model_context_window_invalid",
            message: "model.context_window must be between 1 and i64::MAX".to_string(),
        });
    }
    Ok(())
}

/// A refused effort ceiling: a stable code, a message and the structured facts
/// that explain it. The launch maps it into its own preparation error and the
/// options read shows the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffortCeilingRefusal {
    /// `effort_order_absent`, `effort_above_ceiling` or `model_reasoning_unsupported`.
    pub code: &'static str,
    pub message: String,
    /// The provider whose effort schema was judged.
    pub provider_id: String,
    /// The effective effort judged, when there was one.
    pub requested: Option<String>,
    /// The binding's `max_effort`.
    pub ceiling: String,
    /// The provider's declared order, lowest first; empty when it declares none.
    pub order: Vec<String>,
}

/// Judge a binding's effort ceiling. `effective` is the binding's effort, else
/// the provider's declared default effort. Nothing is clamped: an effort above
/// the ceiling is refused. With no `max_effort` nothing is judged and no
/// `order` is needed. A ceiling against a provider that declares no `order` is
/// refused on the binding, never ordered by map or file order.
pub fn judge_effort_ceiling(
    provider_id: &str,
    effective: Option<&str>,
    max_effort: Option<&str>,
    order: Option<&[String]>,
) -> Result<(), EffortCeilingRefusal> {
    let Some(ceiling) = max_effort else {
        return Ok(());
    };
    let refusal = |code: &'static str, message: String| EffortCeilingRefusal {
        code,
        message,
        provider_id: provider_id.to_string(),
        requested: effective.map(str::to_string),
        ceiling: ceiling.to_string(),
        order: order.map(<[String]>::to_vec).unwrap_or_default(),
    };
    let Some(order) = order else {
        return Err(refusal(
            "effort_order_absent",
            format!(
                "model.reasoning.max_effort is set but provider {provider_id:?} declares no effort order"
            ),
        ));
    };
    let Some(ceiling_position) = order.iter().position(|name| name == ceiling) else {
        return Err(refusal(
            "model_reasoning_unsupported",
            format!(
                "the selected provider route does not declare reasoning effort {ceiling:?} (max_effort)"
            ),
        ));
    };
    let Some(effective) = effective else {
        return Ok(());
    };
    let Some(position) = order.iter().position(|name| name == effective) else {
        return Err(refusal(
            "model_reasoning_unsupported",
            format!("the selected provider route does not declare reasoning effort {effective:?}"),
        ));
    };
    if position > ceiling_position {
        return Err(refusal(
            "effort_above_ceiling",
            format!("reasoning effort {effective:?} is above the binding's max_effort {ceiling:?}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order() -> Vec<String> {
        ["low", "high", "max"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn a_ceiling_with_no_order_is_effort_order_absent() {
        let refusal = judge_effort_ceiling("p", Some("high"), Some("high"), None)
            .expect_err("a ceiling needs an order");
        assert_eq!(refusal.code, "effort_order_absent");
        assert_eq!(refusal.provider_id, "p");
        assert!(refusal.order.is_empty());
    }

    #[test]
    fn an_effort_above_the_ceiling_is_refused_with_requested_ceiling_and_order() {
        let order = order();
        let refusal = judge_effort_ceiling("p", Some("max"), Some("high"), Some(order.as_slice()))
            .expect_err("max is above high");
        assert_eq!(refusal.code, "effort_above_ceiling");
        assert_eq!(refusal.requested.as_deref(), Some("max"));
        assert_eq!(refusal.ceiling, "high");
        assert_eq!(refusal.order, order);
    }

    #[test]
    fn an_effort_at_or_below_the_ceiling_is_accepted() {
        let order = order();
        judge_effort_ceiling("p", Some("high"), Some("high"), Some(order.as_slice())).expect("at");
        judge_effort_ceiling("p", Some("low"), Some("high"), Some(order.as_slice()))
            .expect("below");
        judge_effort_ceiling("p", None, Some("high"), Some(order.as_slice())).expect("no effort");
    }

    #[test]
    fn a_provider_default_above_the_ceiling_is_refused_not_clamped() {
        // The caller passes the provider default as the effective effort when
        // the binding names none.
        let order = order();
        let refusal = judge_effort_ceiling("p", Some("max"), Some("low"), Some(order.as_slice()))
            .expect_err("a default above the ceiling is refused");
        assert_eq!(refusal.code, "effort_above_ceiling");
        assert_eq!(refusal.requested.as_deref(), Some("max"));
    }

    #[test]
    fn no_ceiling_means_no_order_is_needed() {
        judge_effort_ceiling("p", Some("max"), None, None).expect("no ceiling, no order");
        judge_effort_ceiling("p", None, None, None).expect("nothing set");
    }

    #[test]
    fn a_ceiling_outside_the_order_is_refused_like_an_unknown_effort() {
        let order = order();
        let refusal =
            judge_effort_ceiling("p", Some("high"), Some("ultra"), Some(order.as_slice()))
                .expect_err("unknown ceiling");
        assert_eq!(refusal.code, "model_reasoning_unsupported");
    }
}
