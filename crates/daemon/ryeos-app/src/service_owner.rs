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
//! - A request field is a name, or a dotted path of named struct fields
//!   (`target.thread_id`), never an index or a wildcard. A path through a
//!   tagged enum resolves only in the variant that has the field and is
//!   absent in the others.
//! - `request_field` may instead be a non-empty list of fields, each optional
//!   in the request: every field present names a record, and each record's
//!   owner must be the same; none present is what `when_absent` declares,
//!   `collection` (the caller's own records) or `node_wide` (data no owner
//!   holds; only a scope-any capability admits it) or `refused` (the request
//!   must name a record) or `creates` (the request makes a record the caller
//!   will own). `when_absent` is
//!   required beside a list and refused beside a single field.
//! - Beside one field, `when_record_absent: creates` says the request makes
//!   the record it names when no such record exists: a named record that is
//!   absent is judged at the caller's own identity, so a capability at scope
//!   own admits the create; a record that exists is judged at its owner as
//!   always, and one that exists with no owner stays scope any only.
//!   Refused beside any other form.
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

/// What a request that carries none of a service's optional record fields
/// asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenAbsent {
    /// The caller's own records of the kind.
    Collection,
    /// Node-wide data no owner holds.
    NodeWide,
    /// The request is refused, typed: it must name a record.
    Refused,
    /// The request creates a record the caller will own; a capability at
    /// scope own admits it.
    Creates,
}

/// What a request naming a record that does not exist asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhenRecordAbsent {
    /// The absent record answers as one owned by someone else would: only
    /// a scope-any entry admits it.
    #[default]
    Hidden,
    /// The request creates the record, owned by the caller's identity; a
    /// capability at scope own admits it.
    Creates,
}

/// What a service acts on, as its item declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOwner {
    /// A node-wide service.
    None,
    /// One record, named by a request field, or by whichever of several
    /// optional fields the request carries.
    Record {
        record_kind: String,
        /// One field when the request must carry it; several when each is
        /// optional.
        request_fields: Vec<String>,
        /// What a request with none of the optional fields asks for; `None`
        /// when the one field is required.
        when_absent: Option<WhenAbsent>,
        /// What a named record that does not exist asks for; `Creates` only
        /// beside one required field.
        when_record_absent: WhenRecordAbsent,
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
    /// `when_absent` is missing beside a list of fields, present beside one
    /// field, or has another value.
    WhenAbsentMissing,
    WhenAbsentNotAllowed,
    WhenAbsentUnknown(String),
    /// `when_record_absent` is declared beside a form other than one
    /// required field, or has another value.
    WhenRecordAbsentNotAllowed,
    WhenRecordAbsentUnknown(String),
}

impl ServiceOwnerRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "service_owner_missing",
            Self::Invalid(_) | Self::FormUnclear => "service_owner_invalid",
            Self::RefusalMissing => "service_refusal_missing",
            Self::RefusalNotAllowed => "service_refusal_not_allowed",
            Self::RefusalUnknown(_) => "service_refusal_unknown",
            Self::WhenAbsentMissing => "service_when_absent_missing",
            Self::WhenAbsentNotAllowed => "service_when_absent_not_allowed",
            Self::WhenAbsentUnknown(_) => "service_when_absent_unknown",
            Self::WhenRecordAbsentNotAllowed => "service_when_record_absent_not_allowed",
            Self::WhenRecordAbsentUnknown(_) => "service_when_record_absent_unknown",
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
            Self::WhenAbsentMissing => write!(
                f,
                "a service whose `request_field` is a list must declare `when_absent: collection | node_wide | refused | creates`"
            ),
            Self::WhenAbsentNotAllowed => write!(
                f,
                "`when_absent` is declared only beside a `request_field` that is a list"
            ),
            Self::WhenAbsentUnknown(value) => write!(
                f,
                "service field 'when_absent' has invalid value '{value}'; expected collection | node_wide | refused | creates"
            ),
            Self::WhenRecordAbsentNotAllowed => write!(
                f,
                "`when_record_absent` is declared only beside a `request_field` that is one field"
            ),
            Self::WhenRecordAbsentUnknown(value) => write!(
                f,
                "service field 'when_record_absent' has invalid value '{value}'; expected creates"
            ),
            Self::RefusalUnknown(value) => write!(
                f,
                "service field 'non_owner_refusal' has invalid value '{value}'; expected not_found | forbidden"
            ),
        }
    }
}

impl std::error::Error for ServiceOwnerRefusal {}

const OWNER_KEYS: &[&str] = &[
    "none",
    "record_kind",
    "request_field",
    "when_absent",
    "when_record_absent",
    "of",
];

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

/// Whether `path` is one or more named struct fields joined by dots.
pub(crate) fn is_field_path(path: &str) -> bool {
    path.split('.').all(|segment| {
        let mut chars = segment.chars();
        chars
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    })
}

/// The `request_field` declaration: one field name, or a non-empty list of
/// names (each distinct); the flag says it was a list.
fn request_fields(
    map: &serde_json::Map<String, Value>,
) -> Result<Option<(Vec<String>, bool)>, ServiceOwnerRefusal> {
    match map.get("request_field") {
        None => Ok(None),
        Some(Value::String(value)) if is_field_path(value) => {
            Ok(Some((vec![value.clone()], false)))
        }
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut fields = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(value) if !value.trim().is_empty() && !fields.contains(value) => {
                        fields.push(value.clone());
                    }
                    _ => {
                        return Err(ServiceOwnerRefusal::Invalid(
                            "`request_field` entries must be distinct field paths".to_owned(),
                        ));
                    }
                }
            }
            Ok(Some((fields, true)))
        }
        Some(_) => Err(ServiceOwnerRefusal::Invalid(
            "`request_field` must be a field path or a non-empty list of field paths".to_owned(),
        )),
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
    let request_fields = request_fields(map)?;
    let when_absent = match map.get("when_absent") {
        None => None,
        Some(Value::String(value)) => Some(match value.as_str() {
            "collection" => WhenAbsent::Collection,
            "node_wide" => WhenAbsent::NodeWide,
            "refused" => WhenAbsent::Refused,
            "creates" => WhenAbsent::Creates,
            other => return Err(ServiceOwnerRefusal::WhenAbsentUnknown(other.to_owned())),
        }),
        Some(other) => return Err(ServiceOwnerRefusal::WhenAbsentUnknown(other.to_string())),
    };
    let when_record_absent = match map.get("when_record_absent") {
        None => None,
        Some(Value::String(value)) if value == "creates" => Some(WhenRecordAbsent::Creates),
        Some(Value::String(value)) => {
            return Err(ServiceOwnerRefusal::WhenRecordAbsentUnknown(value.clone()));
        }
        Some(other) => {
            return Err(ServiceOwnerRefusal::WhenRecordAbsentUnknown(
                other.to_string(),
            ));
        }
    };
    let single_field =
        matches!(&request_fields, Some((_, false))) && !none && map.get("of").is_none();
    if when_record_absent.is_some() && !single_field {
        return Err(ServiceOwnerRefusal::WhenRecordAbsentNotAllowed);
    }
    let of = match map.get("of") {
        None => false,
        Some(Value::String(value)) if value == "caller" => true,
        Some(_) => {
            return Err(ServiceOwnerRefusal::Invalid(
                "`of` must be `caller`".to_owned(),
            ));
        }
    };
    match (none, record_kind, request_fields, of) {
        (true, None, None, false) => match (refusal, when_absent) {
            (None, None) => Ok(ServiceOwner::None),
            (Some(_), _) => Err(ServiceOwnerRefusal::RefusalNotAllowed),
            (None, Some(_)) => Err(ServiceOwnerRefusal::WhenAbsentNotAllowed),
        },
        (false, Some(kind), Some((fields, is_list)), false) => {
            let when_absent = match (is_list, when_absent) {
                (true, Some(declared)) => Some(declared),
                (true, None) => return Err(ServiceOwnerRefusal::WhenAbsentMissing),
                (false, None) => None,
                (false, Some(_)) => return Err(ServiceOwnerRefusal::WhenAbsentNotAllowed),
            };
            Ok(ServiceOwner::Record {
                record_kind: kind.to_owned(),
                request_fields: fields,
                when_absent,
                when_record_absent: when_record_absent.unwrap_or_default(),
                non_owner_refusal: refusal.ok_or(ServiceOwnerRefusal::RefusalMissing)?,
            })
        }
        (false, Some(kind), None, true) => match (refusal, when_absent) {
            (None, None) => Ok(ServiceOwner::Collection {
                record_kind: kind.to_owned(),
            }),
            (Some(_), _) => Err(ServiceOwnerRefusal::RefusalNotAllowed),
            (None, Some(_)) => Err(ServiceOwnerRefusal::WhenAbsentNotAllowed),
        },
        _ => Err(ServiceOwnerRefusal::FormUnclear),
    }
}

#[cfg(test)]
#[path = "service_owner_tests.rs"]
mod tests;
