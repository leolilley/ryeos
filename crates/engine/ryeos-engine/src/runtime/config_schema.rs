//! `config_schema` — caller parameter validation for the **user
//! tool**.
//!
//! NOT a `RuntimeHandler`. The runtime-handler dispatch loop iterates
//! chain elements (the executor pipeline), but the user's tool
//! item — which owns the public invocation contract — is upstream of
//! the chain. Validating against any chain element's `config_schema`
//! is wrong-by-design (`chain[0]` is always a wrapper/runtime, not the
//! caller-facing tool).
//!
//! Instead, this module exposes a free function `validate_caller_params`
//! that runs as a pre-pass in `plan_builder` against the resolved
//! tool item BEFORE chain expansion. Wrapper / runtime YAMLs may
//! declare their own `config_schema` for documentation, but those are
//! ignored by the engine (`ignored_keys` carries `config_schema`).
//!
//! On validation failure → `EngineError::ParameterValidationFailed`
//! with structured per-error messages.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::Value;

use crate::error::EngineError;

/// Compiled-validator cache keyed by the schema's canonical-JSON hash.
/// Schema compilation (regex builds, keyword resolution) is far more
/// expensive than validation and tool schemas are immutable signed
/// content, so plan building reuses validators across requests. The
/// cache is cleared wholesale if it ever exceeds the cap — simpler
/// than LRU and a node's distinct tool schemas sit nowhere near it.
const VALIDATOR_CACHE_CAP: usize = 512;

fn validator_for_cached(schema: &Value) -> Result<Arc<jsonschema::Validator>, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<jsonschema::Validator>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    let canonical = lillux::canonical_json(schema).map_err(|error| error.to_string())?;
    let key = lillux::sha256_hex(canonical.as_bytes());
    if let Some(validator) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        return Ok(validator);
    }

    let validator = Arc::new(jsonschema::validator_for(schema).map_err(|e| e.to_string())?);
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= VALIDATOR_CACHE_CAP {
        guard.clear();
    }
    guard.insert(key, validator.clone());
    Ok(validator)
}

/// Validate caller params against the root tool's `config_schema`, if
/// the tool item exposes one.
///
/// `tool_block` is the parsed top-level mapping of the resolved
/// item's source file (whatever the kind's parser produced). For
/// YAML/JSON tools that's the deserialized map; for Python/JS tools
/// that's whatever metadata-style mapping the parser exposes.
///
/// If `tool_block` does not contain a `config_schema` key, this is a
/// no-op (no schema declared → no validation).
/// Returns the (possibly coerced) caller params. CLI tail flags arrive
/// as strings (`--max-actions 60` → `"60"`) because arg binding is
/// schema-free; this is the one place with both schema and params, so
/// string→`integer`/`number`/`boolean` coercion happens here, against
/// the declared types, before validation. The coerced value flows
/// downstream so the runtime receives a typed `60`, not `"60"`.
pub fn validate_caller_params(
    tool_block: &Value,
    params: &Value,
    tool_id: &str,
) -> Result<Value, EngineError> {
    let Some(schema) = tool_block.as_object().and_then(|o| o.get("config_schema")) else {
        return Ok(params.clone());
    };

    let mut errors: Vec<String> = Vec::new();
    let coerced = coerce_and_validate(schema, params, |err| {
        errors.push(format!("{}: {}", err.instance_path, err));
    })
    .map_err(|e| EngineError::InvalidRuntimeConfig {
        path: tool_id.to_owned(),
        reason: format!("invalid JSON schema in config_schema: {e}"),
    })?;

    if !errors.is_empty() {
        return Err(EngineError::ParameterValidationFailed {
            tool: tool_id.to_owned(),
            errors,
        });
    }

    Ok(coerced)
}

/// The `extra` key under which an inventory entry carries the digest of its
/// item's `config_schema`, so a consumer can tell whether the schema it was
/// handed is the one launch validates against.
pub const CONFIG_SCHEMA_DIGEST_KEY: &str = "config_schema_digest";

/// SHA-256 over the canonical JSON of a schema; `None` when the schema has no
/// canonical form.
pub fn schema_digest(schema: &Value) -> Option<String> {
    let canonical = lillux::canonical_json(schema).ok()?;
    Some(lillux::sha256_hex(canonical.as_bytes()))
}

/// One way a caller's params miss a `config_schema`, described only from the
/// schema and the JSON type found, never from the caller's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamFault {
    /// JSON pointer to the offending field (for `required`, the missing one).
    pub path: String,
    /// The schema keyword that failed (`type`, `required`, `enum`, ...).
    pub keyword: String,
    /// The keyword's value in the schema, when it is short enough to show.
    pub expected: Option<Value>,
    /// The JSON type found at `path`, or `missing`.
    pub found: &'static str,
}

/// The verdict of [`check_caller_params`].
#[derive(Debug, Clone, PartialEq)]
pub enum ParamCheck {
    /// The params fit; these are the params launch would carry, after the
    /// same coercion [`validate_caller_params`] applies.
    Fits(Value),
    /// The params do not fit.
    Faults(Vec<ParamFault>),
}

/// Longest serialized `expected` value a fault carries.
const FAULT_EXPECTED_MAX_BYTES: usize = 256;

/// The structured form of [`validate_caller_params`] against one
/// `config_schema`: the same coercion and the same validator, so a verdict
/// here is the verdict launch reaches. `Err` is a schema that does not
/// compile.
pub fn check_caller_params(schema: &Value, params: &Value) -> Result<ParamCheck, String> {
    let mut faults: Vec<ParamFault> = Vec::new();
    let coerced = coerce_and_validate(schema, params, |err| {
        faults.push(param_fault(schema, err));
    })?;
    if faults.is_empty() {
        Ok(ParamCheck::Fits(coerced))
    } else {
        Ok(ParamCheck::Faults(faults))
    }
}

/// The faults of `params` against `schema` exactly as given: no coercion, so
/// a string that parses as a number is still a string. `Err` is a schema that
/// does not compile.
pub fn check_exact_params(schema: &Value, params: &Value) -> Result<Vec<ParamFault>, String> {
    let validator = validator_for_cached(schema)?;
    Ok(validator
        .iter_errors(params)
        .map(|err| param_fault(schema, &err))
        .collect())
}

/// The one coercion-then-validation pass both entry points share. Each
/// validation error is handed to `on_error`; the coerced params come back.
fn coerce_and_validate(
    schema: &Value,
    params: &Value,
    mut on_error: impl FnMut(&jsonschema::ValidationError<'_>),
) -> Result<Value, String> {
    let coerced = coerce_params_to_schema(schema, params);
    let validator = validator_for_cached(schema)?;
    for err in validator.iter_errors(&coerced) {
        on_error(&err);
    }
    Ok(coerced)
}

fn param_fault(schema: &Value, err: &jsonschema::ValidationError<'_>) -> ParamFault {
    let schema_path = err.schema_path.to_string();
    let keyword = schema_path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    if let jsonschema::error::ValidationErrorKind::Required { property } = &err.kind {
        let name = property.as_str().unwrap_or_default();
        return ParamFault {
            path: format!("{}/{}", err.instance_path, escape_pointer_token(name)),
            keyword,
            expected: None,
            found: "missing",
        };
    }
    let expected = schema
        .pointer(&schema_path)
        .filter(|value| {
            serde_json::to_string(value).is_ok_and(|text| text.len() <= FAULT_EXPECTED_MAX_BYTES)
        })
        .cloned();
    ParamFault {
        path: err.instance_path.to_string(),
        keyword,
        expected,
        found: json_type_name(&err.instance),
    }
}

fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Coerce top-level string params to the scalar type the schema declares
/// (`integer`/`number`/`boolean`). Only string values are touched, and
/// only when they parse cleanly — a non-parsing string is left as-is so
/// validation still fails with the real type-mismatch message. Nested
/// objects are left untouched (CLI flags are top-level scalars).
fn coerce_params_to_schema(schema: &Value, params: &Value) -> Value {
    let (Some(props), Some(obj)) = (
        schema.get("properties").and_then(Value::as_object),
        params.as_object(),
    ) else {
        return params.clone();
    };

    let mut out = obj.clone();
    for (key, prop_schema) in props {
        let Some(current) = out.get(key).and_then(Value::as_str) else {
            continue;
        };
        if let Some(coerced) = coerce_scalar(current, prop_schema) {
            out.insert(key.clone(), coerced);
        }
    }
    Value::Object(out)
}

fn coerce_scalar(s: &str, prop_schema: &Value) -> Option<Value> {
    let types = schema_types(prop_schema);
    // `integer` is stricter than `number`, so try it first; only fall to
    // `number` if the schema actually allows a float.
    if types.iter().any(|t| t == "integer")
        && let Ok(n) = s.parse::<i64>()
    {
        return Some(Value::from(n));
    }
    if types.iter().any(|t| t == "number")
        && let Ok(f) = s.parse::<f64>()
    {
        return serde_json::Number::from_f64(f).map(Value::Number);
    }
    if types.iter().any(|t| t == "boolean") {
        match s {
            "true" => return Some(Value::Bool(true)),
            "false" => return Some(Value::Bool(false)),
            _ => {}
        }
    }
    None
}

/// The declared JSON-Schema `type`(s) for a property — a single string
/// or an array of strings (`type: [integer, "null"]`).
fn schema_types(prop_schema: &Value) -> Vec<String> {
    match prop_schema.get("type") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn no_schema_is_noop() {
        // Tool item has no config_schema key → always passes.
        let tool = json!({ "version": "1.0.0" });
        validate_caller_params(&tool, &Value::Null, "tool:foo").unwrap();
        validate_caller_params(&tool, &json!({"x": 1}), "tool:foo").unwrap();
    }

    #[test]
    fn valid_params_pass() {
        let tool = json!({
            "config_schema": {
                "type": "object",
                "properties": { "command": { "type": "string" } },
                "required": ["command"]
            }
        });
        validate_caller_params(&tool, &json!({"command": "ls"}), "tool:foo").unwrap();
    }

    #[test]
    fn missing_required_field_fails_loud() {
        let tool = json!({
            "config_schema": {
                "type": "object",
                "properties": { "command": { "type": "string" } },
                "required": ["command"]
            }
        });
        let err = validate_caller_params(&tool, &json!({}), "tool:foo").unwrap_err();
        match err {
            EngineError::ParameterValidationFailed { tool, errors } => {
                assert_eq!(tool, "tool:foo");
                assert!(
                    errors.iter().any(|e| e.contains("command")),
                    "expected error mentioning `command`, got {errors:?}"
                );
            }
            other => panic!("expected ParameterValidationFailed, got {other:?}"),
        }
    }

    #[test]
    fn type_mismatch_fails_loud() {
        let tool = json!({
            "config_schema": {
                "type": "object",
                "properties": { "count": { "type": "integer" } },
                "required": ["count"]
            }
        });
        let err = validate_caller_params(&tool, &json!({"count": "nope"}), "tool:foo").unwrap_err();
        assert!(
            matches!(err, EngineError::ParameterValidationFailed { .. }),
            "expected ParameterValidationFailed, got {err:?}"
        );
    }

    #[test]
    fn malformed_schema_fails_loud() {
        let tool = json!({ "config_schema": { "type": 12345 } });
        let err = validate_caller_params(&tool, &Value::Null, "tool:foo").unwrap_err();
        assert!(
            matches!(err, EngineError::InvalidRuntimeConfig { .. }),
            "expected InvalidRuntimeConfig, got {err:?}"
        );
    }

    fn coerce_schema() -> Value {
        json!({
            "config_schema": {
                "type": "object",
                "properties": {
                    "count": { "type": "integer" },
                    "ratio": { "type": "number" },
                    "flag":  { "type": "boolean" },
                    "name":  { "type": "string" }
                }
            }
        })
    }

    #[test]
    fn coerces_string_flags_to_declared_scalar_types() {
        let tool = coerce_schema();
        let coerced = validate_caller_params(
            &tool,
            &json!({"count": "60", "ratio": "1.5", "flag": "true", "name": "x"}),
            "tool:foo",
        )
        .unwrap();
        assert_eq!(coerced["count"], json!(60));
        assert_eq!(coerced["ratio"], json!(1.5));
        assert_eq!(coerced["flag"], json!(true));
        // Strings stay strings.
        assert_eq!(coerced["name"], json!("x"));
    }

    #[test]
    fn does_not_coerce_already_typed_values() {
        let tool = coerce_schema();
        let coerced =
            validate_caller_params(&tool, &json!({"count": 60, "flag": false}), "tool:foo")
                .unwrap();
        assert_eq!(coerced["count"], json!(60));
        assert_eq!(coerced["flag"], json!(false));
    }

    #[test]
    fn non_parsing_string_is_left_for_validation_to_reject() {
        // "nope" can't become an integer → stays a string → validation
        // fails with the real type-mismatch message.
        let tool = coerce_schema();
        let err = validate_caller_params(&tool, &json!({"count": "nope"}), "tool:foo").unwrap_err();
        assert!(matches!(err, EngineError::ParameterValidationFailed { .. }));
    }

    #[test]
    fn float_string_not_coerced_for_integer_field() {
        // "60.5" is not a valid i64 and the field is integer-only, so it
        // is left as a string and rejected — floats don't sneak in.
        let tool = coerce_schema();
        let err = validate_caller_params(&tool, &json!({"count": "60.5"}), "tool:foo").unwrap_err();
        assert!(matches!(err, EngineError::ParameterValidationFailed { .. }));
    }

    #[test]
    fn no_schema_returns_params_unchanged() {
        let tool = json!({ "version": "1.0.0" });
        let out = validate_caller_params(&tool, &json!({"x": "1"}), "tool:foo").unwrap();
        assert_eq!(out, json!({"x": "1"}));
    }

    fn closed_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "count": { "type": "integer" },
                "mode": { "enum": ["fast", "slow"] },
                "path": { "type": "string" }
            },
            "required": ["path"],
            "additionalProperties": false
        })
    }

    #[test]
    fn a_wrong_type_is_named_by_path_and_type_without_the_value() {
        let ParamCheck::Faults(faults) = check_caller_params(
            &closed_schema(),
            &json!({"path": "a", "count": "private-text"}),
        )
        .unwrap() else {
            panic!("a string for an integer must not fit");
        };
        assert_eq!(
            faults,
            vec![ParamFault {
                path: "/count".to_owned(),
                keyword: "type".to_owned(),
                expected: Some(json!("integer")),
                found: "string",
            }]
        );
        assert!(!format!("{faults:?}").contains("private-text"));
    }

    #[test]
    fn a_missing_required_field_names_the_field() {
        let ParamCheck::Faults(faults) = check_caller_params(&closed_schema(), &json!({})).unwrap()
        else {
            panic!("a missing required field must not fit");
        };
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].path, "/path");
        assert_eq!(faults[0].keyword, "required");
        assert_eq!(faults[0].found, "missing");
    }

    #[test]
    fn an_extra_key_on_a_closed_object_does_not_fit() {
        let ParamCheck::Faults(faults) =
            check_caller_params(&closed_schema(), &json!({"path": "a", "secret-key": 1})).unwrap()
        else {
            panic!("an extra key on a closed object must not fit");
        };
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].keyword, "additionalProperties");
        assert_eq!(faults[0].path, "");
        assert!(!format!("{faults:?}").contains("secret-key"));
    }

    #[test]
    fn a_stringified_object_is_not_repaired() {
        let schema = json!({
            "type": "object",
            "properties": { "options": { "type": "object" } }
        });
        let verdict = check_caller_params(&schema, &json!({"options": "{\"a\": 1}"})).unwrap();
        assert!(matches!(verdict, ParamCheck::Faults(_)));
    }

    #[test]
    fn a_fitting_call_comes_back_with_the_engine_coercion_applied() {
        let verdict =
            check_caller_params(&closed_schema(), &json!({"path": "a", "count": "20"})).unwrap();
        assert_eq!(verdict, ParamCheck::Fits(json!({"path": "a", "count": 20})));
    }

    /// The structured check and launch's validation reach the same verdict,
    /// and on a fit carry the same params.
    #[test]
    fn the_structured_check_agrees_with_launch_validation() {
        let schema = closed_schema();
        let tool = json!({ "config_schema": schema.clone() });
        let fixtures = [
            json!({"path": "a"}),
            json!({"path": "a", "count": 3}),
            json!({"path": "a", "count": "3"}),
            json!({"path": "a", "count": "three"}),
            json!({"path": "a", "count": 1.5}),
            json!({"path": "a", "mode": "fast"}),
            json!({"path": "a", "mode": "medium"}),
            json!({"path": 7}),
            json!({}),
            json!({"path": "a", "extra": true}),
            json!({"count": "x", "extra": null}),
            json!([]),
            Value::Null,
        ];
        for params in fixtures {
            let launch = validate_caller_params(&tool, &params, "tool:foo");
            let check = check_caller_params(&schema, &params).unwrap();
            match (launch, check) {
                (Ok(launched), ParamCheck::Fits(checked)) => assert_eq!(launched, checked),
                (
                    Err(EngineError::ParameterValidationFailed { errors, .. }),
                    ParamCheck::Faults(faults),
                ) => assert_eq!(errors.len(), faults.len(), "fault count for {params}"),
                (launch, check) => {
                    panic!("verdicts differ for {params}: launch {launch:?}, check {check:?}")
                }
            }
        }
    }

    #[test]
    fn a_schema_that_does_not_compile_is_an_error() {
        assert!(check_caller_params(&json!({ "type": 12345 }), &Value::Null).is_err());
    }
}
