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

/// A provider id must be a valid config identity segment: 1-128 bytes of
/// ASCII letters, digits, `.`, `_` and `-`, not starting with `.`, `_` or `-`.
pub fn validate_provider_id(value: &str) -> Result<(), ModelTargetRefusal> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => true,
            b'.' | b'_' | b'-' => index != 0,
            _ => false,
        })
    {
        return Err(ModelTargetRefusal {
            code: "provider_id_invalid",
            message: format!("provider id {value:?} is not a valid config identity segment"),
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

/// The effective effort schema of a provider route as plain data: the declared
/// effort names (sorted), the effort a request runs at when the binding names
/// none, and the declared order from lowest to highest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffortSchemaFacts {
    pub values: Vec<String>,
    pub default: Option<String>,
    pub order: Option<Vec<String>>,
}

/// The effort schema as one provider config declares it, read from the
/// config's own JSON shape. It carries only the keys that decide the effort
/// schema of a route, so unknown keys elsewhere in the config are not this
/// type's concern (the launch's own parse is the strict one).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProviderEffortInputs {
    #[serde(default)]
    pub schemas: Option<SchemasEffortInputs>,
    #[serde(default)]
    pub profiles: Vec<ProfileEffortInputs>,
}

/// A provider config's or a profile's `schemas` block, reduced to its effort.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SchemasEffortInputs {
    #[serde(default)]
    pub reasoning: Option<ReasoningEffortInputs>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReasoningEffortInputs {
    #[serde(default)]
    pub effort: Option<EffortDeclaration>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EffortDeclaration {
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, Value>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub order: Option<Vec<String>>,
}

/// One provider profile: the model-name patterns it matches and, when it
/// declares `schemas`, the block that replaces the config's whole.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProfileEffortInputs {
    #[serde(default)]
    pub r#match: Vec<String>,
    #[serde(default)]
    pub schemas: Option<SchemasEffortInputs>,
}

/// Whether a model name matches a profile pattern: a trailing `*` is a prefix
/// match, a leading `*` a suffix match, anything else exact.
pub fn model_glob_match(pattern: &str, candidate: &str) -> bool {
    match (pattern.strip_suffix('*'), pattern.strip_prefix('*')) {
        (Some(prefix), _) => candidate.starts_with(prefix),
        (_, Some(suffix)) => candidate.ends_with(suffix),
        _ => pattern == candidate,
    }
}

impl ProviderEffortInputs {
    /// The effort schema a request for `model_name` runs under: the first
    /// profile whose pattern matches the model decides. A matching profile
    /// that declares `schemas` replaces the config's `schemas` whole (so it
    /// can also leave effort undeclared); otherwise the config's own applies.
    pub fn effective_effort_schema(&self, model_name: &str) -> Option<EffortSchemaFacts> {
        let schemas = match self.profiles.iter().find(|profile| {
            profile
                .r#match
                .iter()
                .any(|pattern| model_glob_match(pattern, model_name))
        }) {
            Some(profile) if profile.schemas.is_some() => profile.schemas.as_ref(),
            _ => self.schemas.as_ref(),
        };
        let declaration = schemas?.reasoning.as_ref()?.effort.as_ref()?;
        // `values` is a sorted map, so the names are sorted.
        Some(EffortSchemaFacts {
            values: declaration.values.keys().cloned().collect(),
            default: declaration.default.clone(),
            order: declaration.order.clone(),
        })
    }
}

/// The effort a request runs at: the binding's own, else the schema's declared
/// default (never when reasoning is disabled, which sends no effort). `None`
/// when the binding declares no reasoning block at all, so a binding that does
/// not speak of reasoning keeps the provider's own request shape. The one
/// computation the judgement and the launch's sealed reasoning both use, so
/// what is judged is what is sealed and sent.
pub fn effective_effort(
    reasoning: Option<&ReasoningConfig>,
    facts: Option<&EffortSchemaFacts>,
) -> Option<String> {
    let reasoning = reasoning?;
    reasoning.effort.clone().or_else(|| {
        (reasoning.mode != ReasoningMode::Disabled)
            .then(|| facts.and_then(|facts| facts.default.clone()))
            .flatten()
    })
}

/// Judge a binding's reasoning policy against the effort schema of its route:
/// the effective effort is the binding's own, else the schema's default (never
/// when reasoning is disabled, which sends no effort), and it must not exceed
/// the binding's `max_effort`. The one judgement the launch and the options
/// read both call.
pub fn judge_binding_effort(
    provider_id: &str,
    reasoning: Option<&ReasoningConfig>,
    facts: Option<&EffortSchemaFacts>,
) -> Result<(), EffortCeilingRefusal> {
    let Some(reasoning) = reasoning else {
        return Ok(());
    };
    let effective = effective_effort(Some(reasoning), facts);
    judge_effort_ceiling(
        provider_id,
        effective.as_deref(),
        reasoning.max_effort.as_deref(),
        facts.and_then(|facts| facts.order.as_deref()),
    )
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

    fn inputs(value: serde_json::Value) -> ProviderEffortInputs {
        serde_json::from_value(value).expect("inputs")
    }

    #[test]
    fn a_config_without_profiles_uses_its_own_effort_schema() {
        let config = inputs(serde_json::json!({
            "family": "chat_completions",
            "schemas": {"reasoning": {"effort": {
                "path": "e", "values": {"max": 1, "high": 2},
                "default": "high", "order": ["high", "max"]
            }}}
        }));
        let facts = config.effective_effort_schema("any-model").expect("facts");
        assert_eq!(facts.values, vec!["high".to_string(), "max".to_string()]);
        assert_eq!(facts.default.as_deref(), Some("high"));
        assert_eq!(
            facts.order,
            Some(vec!["high".to_string(), "max".to_string()])
        );
        assert!(
            inputs(serde_json::json!({}))
                .effective_effort_schema("m")
                .is_none()
        );
    }

    #[test]
    fn a_matching_profile_with_schemas_replaces_the_effort_schema_whole() {
        let config = inputs(serde_json::json!({
            "schemas": {"reasoning": {"effort": {"path": "e", "values": {"high": 1}}}},
            "profiles": [
                {"name": "a", "match": ["big-*"],
                 "schemas": {"reasoning": {"effort": {
                     "path": "e", "values": {"low": 1, "high": 2}, "order": ["low", "high"]}}}},
                {"name": "b", "match": ["bare"], "schemas": {}},
                {"name": "c", "match": ["keep"]}
            ]
        }));
        let big = config.effective_effort_schema("big-1").expect("override");
        assert_eq!(big.values, vec!["high".to_string(), "low".to_string()]);
        assert!(big.order.is_some());
        // A profile whose `schemas` declares no effort unsets it.
        assert!(config.effective_effort_schema("bare").is_none());
        // A matching profile with no `schemas` keeps the config's own.
        let keep = config.effective_effort_schema("keep").expect("base");
        assert_eq!(keep.values, vec!["high".to_string()]);
        // No match: the config's own.
        assert!(config.effective_effort_schema("other").is_some());
    }

    #[test]
    fn the_first_matching_profile_decides() {
        let config = inputs(serde_json::json!({
            "profiles": [
                {"name": "a", "match": ["m*"], "schemas": {}},
                {"name": "b", "match": ["m1"], "schemas": {"reasoning": {"effort": {"path": "e", "values": {"x": 1}}}}}
            ]
        }));
        assert!(config.effective_effort_schema("m1").is_none());
    }

    #[test]
    fn the_binding_judgement_uses_the_default_unless_reasoning_is_disabled() {
        let facts = EffortSchemaFacts {
            values: vec!["high".to_string(), "max".to_string()],
            default: Some("max".to_string()),
            order: Some(vec!["high".to_string(), "max".to_string()]),
        };
        let reasoning = |mode, effort: Option<&str>| ReasoningConfig {
            mode,
            effort: effort.map(str::to_string),
            max_effort: Some("high".to_string()),
        };
        let refusal = judge_binding_effort(
            "p",
            Some(&reasoning(ReasoningMode::Enabled, None)),
            Some(&facts),
        )
        .expect_err("default max is above high");
        assert_eq!(refusal.code, "effort_above_ceiling");
        judge_binding_effort(
            "p",
            Some(&reasoning(ReasoningMode::Disabled, None)),
            Some(&facts),
        )
        .expect("disabled reasoning sends no default");
        let refusal = judge_binding_effort(
            "p",
            Some(&reasoning(ReasoningMode::Enabled, Some("high"))),
            None,
        )
        .expect_err("no schema, no order");
        assert_eq!(refusal.code, "effort_order_absent");
        judge_binding_effort("p", None, None).expect("no policy");
    }
}
