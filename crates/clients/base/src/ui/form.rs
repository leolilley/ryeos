//! The `form` widget's model: typed field values and their validation.
//!
//! A form's fields come from the signed kind schema's `form` block, in the
//! closed six types. This module holds only what a client does with them:
//! the value a person has entered for a field and the one message an
//! invalid field shows. An action sends an act only when [`validate`] finds
//! no error; the words of each message are fixed here, never composed by a
//! drawing client.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The closed set of field types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormFieldType {
    Choice,
    Choices,
    Text,
    Number,
    List,
    Ref,
}

/// One declared field.
/// What a `list` field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormListOf {
    Text,
    Ref,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormFieldSpec {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub field_type: FormFieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// What a `list` holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<FormListOf>,
    /// The kind a `ref`, or a `list` of `ref`, points at; the picker offers
    /// items of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

/// A form as a view draws it: the kind's declared fields, resolved by the
/// node when the view compiles, and the id of the view's own affordance the
/// form submits through.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub action: String,
    pub fields: Vec<FormFieldSpec>,
}

/// What a person has entered in one field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormValue {
    Text(String),
    Number(f64),
    One(String),
    Many(Vec<String>),
}

/// Why a field is invalid. The message is the one line the field shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormError {
    Required,
    NotAnOption,
    WrongShape,
    BelowMin,
    AboveMax,
    NotFinite,
    EmptyEntry,
}

impl FormError {
    pub fn message(self) -> &'static str {
        match self {
            FormError::Required => "Required",
            FormError::NotAnOption => "Not one of the options",
            FormError::WrongShape => "Not a valid entry",
            FormError::BelowMin => "Below the minimum",
            FormError::AboveMax => "Above the maximum",
            FormError::NotFinite => "Not a number",
            FormError::EmptyEntry => "An entry is empty",
        }
    }
}

/// Validate every field against its entered value. Returns the error of each
/// invalid field by key; an empty map means the action may send.
pub fn validate(
    fields: &[FormFieldSpec],
    values: &BTreeMap<String, FormValue>,
) -> BTreeMap<String, FormError> {
    let mut errors = BTreeMap::new();
    for field in fields {
        if let Some(error) = check(field, values.get(&field.key)) {
            errors.insert(field.key.clone(), error);
        }
    }
    errors
}

fn check(field: &FormFieldSpec, value: Option<&FormValue>) -> Option<FormError> {
    let Some(value) = value.filter(|value| !is_blank(value)) else {
        return field.required.then_some(FormError::Required);
    };
    match (field.field_type, value) {
        (FormFieldType::Text, FormValue::Text(_)) => None,
        (FormFieldType::Number, FormValue::Number(number)) => {
            if !number.is_finite() {
                Some(FormError::NotFinite)
            } else if field.min.is_some_and(|min| *number < min) {
                Some(FormError::BelowMin)
            } else if field.max.is_some_and(|max| *number > max) {
                Some(FormError::AboveMax)
            } else {
                None
            }
        }
        (FormFieldType::Choice, FormValue::One(one)) => {
            (!field.options.contains(one)).then_some(FormError::NotAnOption)
        }
        (FormFieldType::Choices, FormValue::Many(many)) => {
            let mut seen = std::collections::BTreeSet::new();
            if many.iter().any(|one| !field.options.contains(one)) {
                Some(FormError::NotAnOption)
            } else if many.iter().any(|one| !seen.insert(one)) {
                Some(FormError::WrongShape)
            } else {
                None
            }
        }
        (FormFieldType::Ref, FormValue::One(_)) => None,
        (FormFieldType::List, FormValue::Many(many)) => many
            .iter()
            .any(|entry| entry.trim().is_empty())
            .then_some(FormError::EmptyEntry),
        _ => Some(FormError::WrongShape),
    }
}

fn is_blank(value: &FormValue) -> bool {
    match value {
        FormValue::Text(text) | FormValue::One(text) => text.trim().is_empty(),
        FormValue::Many(many) => many.is_empty(),
        FormValue::Number(_) => false,
    }
}

#[cfg(test)]
mod tests;
