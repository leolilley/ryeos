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
}

/// Sampling policy authored on a signed model directive. Shared so the launch
/// and the options read refuse the same sampling blocks.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamplingConfig {
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub seed: Option<u64>,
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
