//! The execution and continuation values a directive launch seals.
//!
//! Each of the two configs reaches launch preparation twice: once merged over
//! every space that may author it (bundle, project, node) and once merged over
//! the bundle and node spaces only. The second is a ceiling: every ceiling
//! field of the first is clamped under it, so a project can lower a ceiling
//! field but never raise it. Fields that are not ceilings pass through from
//! the first value unchanged.
//!
//! A field the project-merged value omits takes the ceiling's value. An
//! explicit `null`, or a value that is not an unsigned integer of the field's
//! width, is refused with a configuration error naming the input and field.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::{
    DirectiveDiagnosticScalar, DirectivePreparationError, DirectivePreparationErrorClass,
    EXECUTION_INPUT,
};

/// Bundle-and-node-only `ryeos-runtime/execution`: the execution ceiling.
pub const EXECUTION_CEILING_INPUT: &str = "execution_ceiling";
/// `ryeos-runtime/continuation` merged over bundle, project and node.
pub const CONTINUATION_INPUT: &str = "continuation";
/// Bundle-and-node-only `ryeos-runtime/continuation`: the continuation ceiling.
pub const CONTINUATION_CEILING_INPUT: &str = "continuation_ceiling";
/// `ryeos-runtime/capability_risk` merged over bundle, project and node.
pub const CAPABILITY_RISK_INPUT: &str = "capability_risk";
/// Bundle-and-node-only `ryeos-runtime/capability_risk`: the risk floor.
pub const CAPABILITY_RISK_FLOOR_INPUT: &str = "capability_risk_floor";

/// Launch runtime data: the clamped execution config.
pub const EFFECTIVE_EXECUTION_KEY: &str = "execution";
/// Launch runtime data: the clamped continuation config.
pub const EFFECTIVE_CONTINUATION_KEY: &str = "continuation";
/// Launch runtime data: the project-merged risk policy, or `null` when absent.
pub const CAPABILITY_RISK_KEY: &str = "capability_risk";
/// Launch runtime data: the bundle-and-node risk floor, or `null` when absent.
pub const CAPABILITY_RISK_FLOOR_KEY: &str = "capability_risk_floor";

/// How the runtime reads a zero in a ceiling field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroMeans {
    /// Zero switches the bound off. A zero or absent value is unlimited on
    /// either side of the clamp, so a zero project value cannot escape a
    /// bounded ceiling and a zero ceiling leaves the project value alone.
    Unlimited,
    /// Zero is the smallest bound. The clamp is a plain minimum.
    Zero,
}

/// The integer width the runtime's typed config gives a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldWidth {
    U32,
    U64,
}

/// One ceiling field: its path inside the config mapping, how zero reads and
/// its integer width.
#[derive(Debug, Clone, Copy)]
pub struct CeilingField {
    pub path: &'static [&'static str],
    pub zero: ZeroMeans,
    pub width: FieldWidth,
}

const fn field(path: &'static [&'static str], zero: ZeroMeans, width: FieldWidth) -> CeilingField {
    CeilingField { path, zero, width }
}

/// The ceiling fields of `ryeos-runtime/execution`.
pub const EXECUTION_CEILING_FIELDS: &[CeilingField] = &[
    field(
        &["max_provider_output_tokens_per_turn"],
        ZeroMeans::Unlimited,
        FieldWidth::U64,
    ),
    field(
        &["max_stream_output_bytes_per_turn"],
        ZeroMeans::Unlimited,
        FieldWidth::U64,
    ),
    field(
        &["max_provider_stream_frame_bytes"],
        ZeroMeans::Unlimited,
        FieldWidth::U64,
    ),
    field(&["timeout_seconds"], ZeroMeans::Zero, FieldWidth::U64),
    field(&["retries"], ZeroMeans::Zero, FieldWidth::U32),
    field(&["retry_after_max_ms"], ZeroMeans::Zero, FieldWidth::U64),
    field(&["backoff_base_ms"], ZeroMeans::Zero, FieldWidth::U64),
    field(&["backoff_max_ms"], ZeroMeans::Zero, FieldWidth::U64),
    field(&["tool_concurrency"], ZeroMeans::Zero, FieldWidth::U32),
    field(
        &["observing_hooks_per_turn"],
        ZeroMeans::Zero,
        FieldWidth::U32,
    ),
];

/// The ceiling fields of `ryeos-runtime/continuation`.
pub const CONTINUATION_CEILING_FIELDS: &[CeilingField] = &[
    field(&["chain_depth_limit"], ZeroMeans::Zero, FieldWidth::U32),
    field(&["carry_turns_cap"], ZeroMeans::Zero, FieldWidth::U32),
    field(
        &["successor_start_tokens"],
        ZeroMeans::Zero,
        FieldWidth::U64,
    ),
    field(
        &["compaction", "max_overflow_recoveries_per_chain"],
        ZeroMeans::Zero,
        FieldWidth::U32,
    ),
    field(
        &["compaction", "summary", "max_output_tokens"],
        ZeroMeans::Zero,
        FieldWidth::U64,
    ),
];

/// The execution config a launch seals: the project-merged `execution` value
/// with every ceiling field clamped under `execution_ceiling`.
pub fn effective_execution(
    execution: Option<&Value>,
    ceiling: Option<&Value>,
) -> Result<Value, DirectivePreparationError> {
    clamp_config(
        EXECUTION_INPUT,
        execution,
        EXECUTION_CEILING_INPUT,
        ceiling,
        EXECUTION_CEILING_FIELDS,
    )
}

/// The continuation config a launch seals: the project-merged `continuation`
/// value with every ceiling field clamped under `continuation_ceiling`.
pub fn effective_continuation(
    continuation: Option<&Value>,
    ceiling: Option<&Value>,
) -> Result<Value, DirectivePreparationError> {
    clamp_config(
        CONTINUATION_INPUT,
        continuation,
        CONTINUATION_CEILING_INPUT,
        ceiling,
        CONTINUATION_CEILING_FIELDS,
    )
}

/// Clamp `value` under `bound`. `None` is an absent key.
pub fn clamp_field(zero: ZeroMeans, value: Option<u64>, bound: Option<u64>) -> Option<u64> {
    let bound = match (zero, bound) {
        (_, None) | (ZeroMeans::Unlimited, Some(0)) => return value,
        (_, Some(bound)) => bound,
    };
    match (zero, value) {
        (_, None) | (ZeroMeans::Unlimited, Some(0)) => Some(bound),
        (_, Some(value)) => Some(value.min(bound)),
    }
}

fn clamp_config(
    value_input: &'static str,
    value: Option<&Value>,
    ceiling_input: &'static str,
    ceiling: Option<&Value>,
    fields: &[CeilingField],
) -> Result<Value, DirectivePreparationError> {
    let value = mapping(value_input, value)?;
    let ceiling = mapping(ceiling_input, ceiling)?;
    let mut effective = value.cloned().unwrap_or_default();
    for field in fields {
        let current = read_field(value_input, value, field)?;
        let bound = read_field(ceiling_input, ceiling, field)?;
        if let Some(clamped) = clamp_field(field.zero, current, bound) {
            write_field(&mut effective, field.path, clamped);
        }
    }
    Ok(Value::Object(effective))
}

fn mapping<'a>(
    input: &'static str,
    value: Option<&'a Value>,
) -> Result<Option<&'a Map<String, Value>>, DirectivePreparationError> {
    match value {
        None => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err(refusal(
            input,
            format!("config input {input} must be a mapping"),
        )),
    }
}

fn read_field(
    input: &'static str,
    root: Option<&Map<String, Value>>,
    field: &CeilingField,
) -> Result<Option<u64>, DirectivePreparationError> {
    let Some(mut map) = root else {
        return Ok(None);
    };
    let (last, parents) = field
        .path
        .split_last()
        .expect("a ceiling field path is never empty");
    for (depth, segment) in parents.iter().enumerate() {
        match map.get(*segment) {
            None => return Ok(None),
            Some(Value::Object(inner)) => map = inner,
            Some(_) => {
                return Err(refusal(
                    input,
                    format!(
                        "config input {input}: {} must be a mapping",
                        field.path[..=depth].join(".")
                    ),
                ));
            }
        }
    }
    let Some(value) = map.get(*last) else {
        return Ok(None);
    };
    let limit = match field.width {
        FieldWidth::U32 => u64::from(u32::MAX),
        FieldWidth::U64 => u64::MAX,
    };
    match value.as_u64() {
        Some(number) if number <= limit => Ok(Some(number)),
        _ => Err(refusal(
            input,
            format!(
                "config input {input}: {} must be an unsigned integer of at most {limit}, got \
                 {}; omit the key to take the ceiling",
                field.path.join("."),
                value_kind(value)
            ),
        )),
    }
}

fn write_field(root: &mut Map<String, Value>, path: &[&str], value: u64) {
    let (last, parents) = path
        .split_last()
        .expect("a ceiling field path is never empty");
    let mut map = root;
    for segment in parents {
        let entry = map
            .entry((*segment).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        map = entry
            .as_object_mut()
            .expect("read_field admitted only mappings on a ceiling field path");
    }
    map.insert((*last).to_string(), Value::from(value));
}

fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a bool",
        Value::Number(number) if number.is_f64() => "a fractional number",
        Value::Number(_) => "a negative or out-of-range integer",
        Value::String(_) => "a string",
        Value::Array(_) => "a sequence",
        Value::Object(_) => "a mapping",
    }
}

fn refusal(input: &'static str, message: String) -> DirectivePreparationError {
    DirectivePreparationError {
        code: "launch_config_value_invalid",
        message,
        classification: DirectivePreparationErrorClass::Configuration,
        binding: None,
        details: BTreeMap::from([(
            "config_input".to_string(),
            DirectiveDiagnosticScalar::String(input.to_string()),
        )]),
    }
}
