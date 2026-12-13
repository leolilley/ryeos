//! What a service item says about the owner of what it acts on.
//!
//! A signed service item declares `owner`, one of:
//!
//! - `owner: { none: true }`: a node-wide service; only a scope-any
//!   capability admits it.
//! - `owner: { record_kind: <kind>, request_field: <field> }`: the request
//!   field names one record of that kind, and the gate reads the record's
//!   owner before the handler runs. `non_owner_refusal` is then required and
//!   says whether a caller the owner check turns away is answered `not_found`
//!   (existence hidden) or `forbidden`.
//! - `owner: { record_kind: <kind>, of: caller }`: a collection of the
//!   caller's own records of that kind; the handler returns only records the
//!   caller's identity owns, and a scope-any holder sees every owner's.
//!
//! An item with no `owner`, with more than one form, or with a
//! `non_owner_refusal` beside a form that takes none is refused, typed. No
//! default exists.

use std::collections::HashMap;

use serde_json::Value;

/// How a refusal to a non-owner is spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonOwnerRefusal {
    /// The caller learns nothing about whether the record exists.
    NotFound,
    /// The caller is told it may not.
    Forbidden,
}

/// What a service acts on, as its item declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOwner {
    /// A node-wide service.
    None,
    /// One record, named by a request field.
    Record {
        record_kind: String,
        request_field: String,
        non_owner_refusal: NonOwnerRefusal,
    },
    /// The caller's own records of a kind.
    Collection { record_kind: String },
}

/// Why a service item's `owner` declaration is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOwnerRefusal {
    Missing,
    /// Not a mapping, an unknown key, or a value of the wrong type.
    Invalid(String),
    /// No form, or more than one, is declared.
    FormUnclear,
    /// `non_owner_refusal` is absent beside a record, or present beside a
    /// form that takes none.
    RefusalMissing,
    RefusalNotAllowed,
    RefusalUnknown(String),
}

impl ServiceOwnerRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "service_owner_missing",
            Self::Invalid(_) | Self::FormUnclear => "service_owner_invalid",
            Self::RefusalMissing => "service_refusal_missing",
            Self::RefusalNotAllowed => "service_refusal_not_allowed",
            Self::RefusalUnknown(_) => "service_refusal_unknown",
        }
    }
}

impl std::fmt::Display for ServiceOwnerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "service item must declare `owner`"),
            Self::Invalid(why) => write!(f, "service field 'owner' is invalid: {why}"),
            Self::FormUnclear => write!(
                f,
                "service field 'owner' must be exactly one of `{{none: true}}`, \
                 `{{record_kind, request_field}}` or `{{record_kind, of: caller}}`"
            ),
            Self::RefusalMissing => write!(
                f,
                "a service that names one record must declare `non_owner_refusal: not_found | forbidden`"
            ),
            Self::RefusalNotAllowed => write!(
                f,
                "`non_owner_refusal` is declared only beside an owner that names one record"
            ),
            Self::RefusalUnknown(value) => write!(
                f,
                "service field 'non_owner_refusal' has invalid value '{value}'; expected not_found | forbidden"
            ),
        }
    }
}

impl std::error::Error for ServiceOwnerRefusal {}

const OWNER_KEYS: &[&str] = &["none", "record_kind", "request_field", "of"];

fn text<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ServiceOwnerRefusal> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(Some(value.as_str())),
        Some(_) => Err(ServiceOwnerRefusal::Invalid(format!(
            "`{key}` must be a non-empty string"
        ))),
    }
}

/// The service's declared owner. An absent or malformed declaration is
/// refused; nothing is assumed.
pub fn extract_service_owner(
    metadata_extra: &HashMap<String, Value>,
) -> Result<ServiceOwner, ServiceOwnerRefusal> {
    let refusal = match metadata_extra.get("non_owner_refusal") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(match value.as_str() {
            "not_found" => NonOwnerRefusal::NotFound,
            "forbidden" => NonOwnerRefusal::Forbidden,
            other => return Err(ServiceOwnerRefusal::RefusalUnknown(other.to_owned())),
        }),
        Some(other) => return Err(ServiceOwnerRefusal::RefusalUnknown(other.to_string())),
    };
    let map = match metadata_extra.get("owner") {
        None | Some(Value::Null) => return Err(ServiceOwnerRefusal::Missing),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(ServiceOwnerRefusal::Invalid("must be a mapping".to_owned()));
        }
    };
    if let Some(unknown) = map.keys().find(|key| !OWNER_KEYS.contains(&key.as_str())) {
        return Err(ServiceOwnerRefusal::Invalid(format!(
            "unknown key `{unknown}`"
        )));
    }
    let none = match map.get("none") {
        None => false,
        Some(Value::Bool(true)) => true,
        Some(_) => {
            return Err(ServiceOwnerRefusal::Invalid(
                "`none` must be `true`".to_owned(),
            ));
        }
    };
    let record_kind = text(map, "record_kind")?;
    let request_field = text(map, "request_field")?;
    let of = match map.get("of") {
        None => false,
        Some(Value::String(value)) if value == "caller" => true,
        Some(_) => {
            return Err(ServiceOwnerRefusal::Invalid(
                "`of` must be `caller`".to_owned(),
            ));
        }
    };
    match (none, record_kind, request_field, of) {
        (true, None, None, false) => match refusal {
            None => Ok(ServiceOwner::None),
            Some(_) => Err(ServiceOwnerRefusal::RefusalNotAllowed),
        },
        (false, Some(kind), Some(field), false) => Ok(ServiceOwner::Record {
            record_kind: kind.to_owned(),
            request_field: field.to_owned(),
            non_owner_refusal: refusal.ok_or(ServiceOwnerRefusal::RefusalMissing)?,
        }),
        (false, Some(kind), None, true) => match refusal {
            None => Ok(ServiceOwner::Collection {
                record_kind: kind.to_owned(),
            }),
            Some(_) => Err(ServiceOwnerRefusal::RefusalNotAllowed),
        },
        _ => Err(ServiceOwnerRefusal::FormUnclear),
    }
}

#[cfg(test)]
#[path = "service_owner_tests.rs"]
mod tests;
