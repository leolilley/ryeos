//! The media types a service item declares for the files its answer names.
//!
//! A stored blob carries no type. A service that labels the bytes it returns
//! declares, in its signed item, a `media_types` table keyed by file extension
//! and a `default_media_type` for every other name. Both are required of such
//! a service and neither has a default in code: an item that lacks one, or
//! that declares one its handler does not read, is refused at load. The table
//! is bounded by the item's own `limits.max_media_types`.
//!
//! The extension of a name is the text after the last `.` of its last path
//! component, when that dot is neither the first nor the last character of
//! the component. A name with no such extension, and a read that has no name
//! at all, takes the default. A lookup folds the extension to lower case; the
//! table's keys must already be lower case.
//!
//! The label is for a reader's screen: nothing trusts it, branches on it or
//! reinterprets the bytes by it.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::service_registry::ServiceLimits;

/// The item field holding the extension-to-type table.
pub const MEDIA_TYPES_FIELD: &str = "media_types";
/// The item field holding the type for every other name.
pub const DEFAULT_MEDIA_TYPE_FIELD: &str = "default_media_type";
/// The limit bounding how many extensions the table may name.
pub const MAX_MEDIA_TYPES_LIMIT: &str = "max_media_types";

/// The longest media type, in bytes: each of the type and subtype is at most
/// 127 characters (RFC 6838), plus the slash.
const MAX_MEDIA_TYPE_BYTES: usize = 255;
const MAX_EXTENSION_BYTES: usize = 32;

/// Why a service item's media-type declaration is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaTypesRefusal {
    /// A field the service's handler reads is absent.
    Missing { field: &'static str },
    /// A field is declared that the service's handler does not read.
    Unread { field: &'static str },
    /// A field is present but malformed; the text says how.
    Invalid { field: &'static str, reason: String },
    /// The table names more extensions than `limits.max_media_types`.
    OverLimit { count: usize, limit: u64 },
}

impl MediaTypesRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing { .. } => "service_media_types_missing",
            Self::Unread { .. } => "service_media_types_unread",
            Self::Invalid { .. } => "service_media_types_invalid",
            Self::OverLimit { .. } => "service_media_types_over_limit",
        }
    }
}

impl std::fmt::Display for MediaTypesRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { field } => write!(f, "service item must declare `{field}`"),
            Self::Unread { field } => {
                write!(f, "the handler reads no `{field}`; remove it from the item")
            }
            Self::Invalid { field, reason } => write!(f, "service field `{field}` {reason}"),
            Self::OverLimit { count, limit } => write!(
                f,
                "service field `{MEDIA_TYPES_FIELD}` names {count} extensions, over its \
                 `{MAX_MEDIA_TYPES_LIMIT}` limit of {limit}"
            ),
        }
    }
}

impl std::error::Error for MediaTypesRefusal {}

/// A verified item's declared media types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceMediaTypes {
    by_extension: BTreeMap<String, String>,
    default: String,
}

impl ServiceMediaTypes {
    /// The declared types exactly as given, for handler tests that call a
    /// handler without its signed item.
    pub fn from_declared<'a>(
        default: &str,
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        Self {
            by_extension: entries
                .into_iter()
                .map(|(extension, media_type)| (extension.to_owned(), media_type.to_owned()))
                .collect(),
            default: default.to_owned(),
        }
    }

    /// The type of the file `name`, or the declared default when the name has
    /// no extension or none the table lists, or when there is no name.
    pub fn for_name(&self, name: Option<&str>) -> &str {
        name.and_then(extension_of)
            .and_then(|extension| self.by_extension.get(&extension.to_ascii_lowercase()))
            .map_or(self.default.as_str(), String::as_str)
    }
}

/// The text after the last `.` of the last path component of `name`, when
/// that dot is neither the first nor the last character of the component.
pub fn extension_of(name: &str) -> Option<&str> {
    let component = name.rsplit('/').next().unwrap_or(name);
    let dot = component.rfind('.')?;
    (dot > 0 && dot + 1 < component.len()).then(|| &component[dot + 1..])
}

fn is_token(text: &str, allowed: impl Fn(char) -> bool) -> bool {
    !text.is_empty() && text.chars().all(allowed)
}

fn valid_extension(extension: &str) -> bool {
    extension.len() <= MAX_EXTENSION_BYTES
        && is_token(extension, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '+' | '-')
        })
}

/// `type/subtype`, each part a lower-case RFC 6838 restricted name, with no
/// parameters.
fn valid_media_type(media_type: &str) -> bool {
    let name_char = |c: char| {
        c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-')
    };
    let part = |text: &str| {
        text.len() <= 127
            && is_token(text, name_char)
            && text.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
    };
    media_type.len() <= MAX_MEDIA_TYPE_BYTES
        && media_type
            .split_once('/')
            .is_some_and(|(kind, sub)| part(kind) && part(sub))
}

/// Read an item's media-type declaration. `Ok(None)` when it declares
/// neither field; one without the other is refused. The table's size is
/// bounded by the item's `max_media_types` limit, which the item must declare.
pub fn extract_service_media_types(
    metadata_extra: &HashMap<String, Value>,
    limits: &ServiceLimits,
) -> Result<Option<ServiceMediaTypes>, MediaTypesRefusal> {
    let table = metadata_extra.get(MEDIA_TYPES_FIELD);
    let default = metadata_extra.get(DEFAULT_MEDIA_TYPE_FIELD);
    let (table, default) = match (table, default) {
        (None, None) => return Ok(None),
        (None, Some(_)) => {
            return Err(MediaTypesRefusal::Missing {
                field: MEDIA_TYPES_FIELD,
            });
        }
        (Some(_), None) => {
            return Err(MediaTypesRefusal::Missing {
                field: DEFAULT_MEDIA_TYPE_FIELD,
            });
        }
        (Some(table), Some(default)) => (table, default),
    };
    let invalid = |field, reason: &str| MediaTypesRefusal::Invalid {
        field,
        reason: reason.to_owned(),
    };
    let default = default
        .as_str()
        .filter(|text| valid_media_type(text))
        .ok_or_else(|| {
            invalid(
                DEFAULT_MEDIA_TYPE_FIELD,
                "must be a lower-case `type/subtype` of at most 255 bytes",
            )
        })?
        .to_owned();
    let Value::Object(table) = table else {
        return Err(invalid(MEDIA_TYPES_FIELD, "must be a mapping"));
    };
    let limit = limits
        .get(MAX_MEDIA_TYPES_LIMIT)
        .ok_or_else(|| MediaTypesRefusal::Missing {
            field: MAX_MEDIA_TYPES_LIMIT,
        })?;
    if u64::try_from(table.len()).unwrap_or(u64::MAX) > limit {
        return Err(MediaTypesRefusal::OverLimit {
            count: table.len(),
            limit,
        });
    }
    let mut by_extension = BTreeMap::new();
    for (extension, media_type) in table {
        if !valid_extension(extension) {
            return Err(MediaTypesRefusal::Invalid {
                field: MEDIA_TYPES_FIELD,
                reason: format!(
                    "key `{extension}` must be a lower-case extension of at most \
                     {MAX_EXTENSION_BYTES} bytes with no dot"
                ),
            });
        }
        let media_type = media_type
            .as_str()
            .filter(|text| valid_media_type(text))
            .ok_or_else(|| MediaTypesRefusal::Invalid {
                field: MEDIA_TYPES_FIELD,
                reason: format!(
                    "value for `{extension}` must be a lower-case `type/subtype` of at most \
                     {MAX_MEDIA_TYPE_BYTES} bytes"
                ),
            })?;
        by_extension.insert(extension.clone(), media_type.to_owned());
    }
    Ok(Some(ServiceMediaTypes {
        by_extension,
        default,
    }))
}

/// Refuses an item that declares media types its handler does not read, or
/// lacks the ones it does.
pub fn check_service_media_types(
    metadata_extra: &HashMap<String, Value>,
    limits: &ServiceLimits,
    read_by_handler: bool,
) -> Result<(), MediaTypesRefusal> {
    match (
        extract_service_media_types(metadata_extra, limits)?,
        read_by_handler,
    ) {
        (Some(_), true) | (None, false) => Ok(()),
        (None, true) => Err(MediaTypesRefusal::Missing {
            field: MEDIA_TYPES_FIELD,
        }),
        (Some(_), false) => Err(MediaTypesRefusal::Unread {
            field: MEDIA_TYPES_FIELD,
        }),
    }
}

#[cfg(test)]
#[path = "service_media_types_tests.rs"]
mod tests;
