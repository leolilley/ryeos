//! A kind's authored form: the fields a person fills in to make or change an
//! item of the kind, declared in the kind schema's top-level `form` block.
//!
//! Only the shape is checked here. The six field types are closed: a schema
//! naming any other type is refused when the kind registry loads.

use crate::error::EngineError;

/// The closed set of field types a form may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormFieldType {
    /// One of a fixed list of options.
    Choice,
    /// Any number of a fixed list of options.
    Choices,
    /// Free text.
    Text,
    /// A number, optionally bounded.
    Number,
    /// An ordered list whose entries are text or references (`of`).
    List,
    /// A reference to another item the caller may read.
    Ref,
}

/// The entry type of a `list` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormListOf {
    Text,
    Ref,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormField {
    /// Key of the value in the submitted document.
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub field_type: FormFieldType,
    #[serde(default)]
    pub required: bool,
    /// The options of a `choice` or `choices` field.
    #[serde(default)]
    pub options: Vec<String>,
    /// What a `list` holds.
    #[serde(default)]
    pub of: Option<FormListOf>,
    /// The kind a `ref` field, or a `list` of `ref`, points at.
    #[serde(default)]
    pub of_kind: Option<String>,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormDecl {
    #[serde(default)]
    pub title: Option<String>,
    /// The existing action route the form submits through.
    pub action: String,
    pub fields: Vec<FormField>,
}

impl FormDecl {
    pub(super) fn validate(&self, display: &str) -> Result<(), EngineError> {
        let refuse = |why: String| {
            Err(EngineError::SchemaLoaderError {
                reason: format!("{display}: invalid `form`: {why}"),
            })
        };
        if self.action.trim().is_empty() {
            return refuse("names no action".into());
        }
        if self.fields.is_empty() {
            return refuse("declares no fields".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for field in &self.fields {
            if field.key.trim().is_empty() || field.label.trim().is_empty() {
                return refuse("a field has an empty key or label".into());
            }
            if !seen.insert(field.key.as_str()) {
                return refuse(format!("field `{}` is declared twice", field.key));
            }
            let has_options = !field.options.is_empty();
            match field.field_type {
                FormFieldType::Choice | FormFieldType::Choices if !has_options => {
                    return refuse(format!("field `{}` lists no options", field.key));
                }
                FormFieldType::Choice | FormFieldType::Choices => {}
                _ if has_options => {
                    return refuse(format!("field `{}` takes no options", field.key));
                }
                _ => {}
            }
            let list_of = match (field.field_type, field.of) {
                (FormFieldType::List, None) => {
                    return refuse(format!(
                        "list field `{}` needs `of` (text or ref)",
                        field.key
                    ));
                }
                (FormFieldType::List, of) => of,
                (_, Some(_)) => {
                    return refuse(format!("field `{}`: `of` belongs to `list`", field.key));
                }
                _ => None,
            };
            let points_at_kind =
                field.field_type == FormFieldType::Ref || list_of == Some(FormListOf::Ref);
            if points_at_kind != field.of_kind.is_some() {
                return refuse(format!(
                    "field `{}`: `of_kind` belongs to `ref` fields and lists of `ref`, which need it",
                    field.key
                ));
            }
            if (field.min.is_some() || field.max.is_some())
                && field.field_type != FormFieldType::Number
            {
                return refuse(format!("field `{}`: bounds belong to `number`", field.key));
            }
            if field.min.is_some_and(|v| !v.is_finite())
                || field.max.is_some_and(|v| !v.is_finite())
            {
                return refuse(format!("field `{}`: bounds must be finite", field.key));
            }
            if field.min.zip(field.max).is_some_and(|(min, max)| min > max) {
                return refuse(format!("field `{}`: min exceeds max", field.key));
            }
        }
        Ok(())
    }
}

impl FormDecl {
    /// Every kind a `ref` field (or a list of `ref`) names.
    pub(super) fn referenced_kinds(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().filter_map(|field| {
            field
                .of_kind
                .as_deref()
                .map(|kind| (field.key.as_str(), kind))
        })
    }
}
