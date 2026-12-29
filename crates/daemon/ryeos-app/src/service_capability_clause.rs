//! What a service item says about capabilities a request value adds.
//!
//! A signed service item may declare `capability_by_value`, beside its
//! `required_caps`: a list of clauses, each on its own request field.
//!
//! ```yaml
//! capability_by_value:
//!   - request_field: command_type    # a dotted path of named fields
//!     applies: always                # always | record_named
//!     cases:
//!       - {value: interrupt, adds: <capability>, must_be_named: false}
//!       - {value: stop, adds: <capability>, must_be_named: true,
//!          refusal_code: <code>}
//!       - {value: cancel, adds: nothing}
//!     other_value: refused           # refused | nothing | <capability>
//!     absent: refused                # refused | nothing | <capability>
//!   - request_field: target.rebind
//!     applies: always
//!     present: {adds: <capability>, must_be_named: false}
//!     absent: nothing
//! ```
//!
//! The gate reads the request's value at each clause's `request_field` and
//! requires every capability the clauses add, together with the item's own,
//! at the same target. A value clause matches a string or a boolean against
//! its `cases`; a `present` clause adds its capability whenever the field
//! exists, whatever its value (`null`, an empty map and an empty list
//! included), so the gate never judges less than a handler could read there.
//! `nothing` adds no capability, and `refused` refuses the request.
//! `applies: record_named` reads the clause only when the request names the
//! record the owner block declares, so a request that creates one needs the
//! item's own capability only; it is declared only beside an owner that
//! names one record and creates it when the request names none.
//!
//! A case that adds a capability states `must_be_named`: when true, only a
//! grant entry that names the capability meets it, never a wildcard. It may
//! also state `refusal_code`, the code a caller turned away for lack of that
//! capability is answered with. `nothing` carries neither.
//!
//! Every field is required: nothing is defaulted, and a malformed clause is
//! refused, typed.

use std::collections::HashMap;

use serde_json::Value;

use crate::service_owner::{ServiceOwner, WhenAbsent};

/// What a case, or a value no case names, asks of the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requires {
    /// The item's own capabilities only.
    Nothing,
    /// The item's own capabilities and this one.
    Capability(Added),
    /// The request is refused.
    Refused,
}

/// A capability a case adds, with how a grant must hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub capability: String,
    /// Only an entry that names the capability meets it; a wildcard never does.
    pub must_be_named: bool,
    /// The code a caller without it is answered with, in place of the gate's own.
    pub refusal_code: Option<String>,
}

/// What a caller turned away for lack of a must-be-named capability is
/// answered: built here once, so the gate and every other check that judges
/// the capability answer the same body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRefusal {
    pub code: String,
    pub status: u16,
    pub body: Value,
}

/// The code of a refusal for a must-be-named capability whose case states
/// none, so a refusal never carries an empty code.
pub const NAMED_CAPABILITY_REQUIRED: &str = "capability_must_be_named";

impl Added {
    /// The answer for a caller whose grant does not name this capability.
    pub fn refusal(&self) -> NamedRefusal {
        let code = self
            .refusal_code
            .clone()
            .unwrap_or_else(|| NAMED_CAPABILITY_REQUIRED.to_owned());
        NamedRefusal {
            status: 403,
            body: serde_json::json!({
                "code": code,
                "message": format!(
                    "`{}` is a separate scope that a grant must name: an entry that only \
                     matches it by a wildcard does not hold it",
                    self.capability
                ),
            }),
            code,
        }
    }

    /// An added capability with no further condition.
    pub fn plain(capability: &str) -> Self {
        Self {
            capability: capability.to_owned(),
            must_be_named: false,
            refusal_code: None,
        }
    }
}

/// When the clause is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    Always,
    /// Only when the request names the record the owner block declares.
    RecordNamed,
}

/// The value of one case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseValue {
    Text(String),
    Flag(bool),
}

impl CaseValue {
    fn matches(&self, value: &Value) -> bool {
        match (self, value) {
            (Self::Text(text), Value::String(found)) => text == found,
            (Self::Flag(flag), Value::Bool(found)) => flag == found,
            _ => false,
        }
    }
}

/// One clause of a service item's `capability_by_value` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityByValue {
    pub request_field: String,
    /// A `present` clause: what a request in which the field exists
    /// requires, whatever its value. Its `cases` are empty and its
    /// `other_value` is never read.
    pub present: Option<Requires>,
    /// Where the word matched against `cases` comes from, when it is not the
    /// request's own value.
    pub declared_by: Option<DeclaredBy>,
    pub applies: Applies,
    /// Each value with what it requires; never `Refused`.
    pub cases: Vec<(CaseValue, Requires)>,
    pub other_value: Requires,
    pub absent: Requires,
}

/// The word a registered resolver reads for the request's value from a
/// record the request names: `resolver` by its registered name, with the
/// record id at `record_field`. The gate calls it only once the caller is
/// judged for the record with the base capabilities, since the record may be
/// another identity's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredBy {
    pub resolver: String,
    pub record_field: String,
}

impl CapabilityByValue {
    /// Every capability a case of this clause declares must be named, with
    /// the refusal code the case states.
    pub fn named(&self) -> Vec<Added> {
        self.cases
            .iter()
            .map(|(_, requires)| requires)
            .chain(self.present.as_ref())
            .filter_map(|requires| match requires {
                Requires::Capability(added) if added.must_be_named => Some(added.clone()),
                _ => None,
            })
            .collect()
    }

    /// What a request whose value at `request_field` is `value` requires.
    /// For a `present` clause any value counts, `null` included; for a value
    /// clause `null` counts as absent.
    pub fn requires(&self, value: Option<&Value>) -> &Requires {
        if let Some(present) = &self.present {
            return match value {
                Some(_) => present,
                None => &self.absent,
            };
        }
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return &self.absent;
        };
        self.cases
            .iter()
            .find(|(case, _)| case.matches(value))
            .map_or(&self.other_value, |(_, requires)| requires)
    }
}

/// Why a service item's `capability_by_value` clause is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClauseRefusal {
    /// Not a mapping, an unknown key, or a value of the wrong type.
    Invalid(String),
    FieldInvalid,
    CasesEmpty,
    ValueInvalid,
    ValueDuplicate,
    CapabilityInvalid(String),
    /// `applies`, `other_value` or `absent` is not declared.
    WordMissing(&'static str),
    /// `applies` is not a known word, or `record_named` is declared beside
    /// an owner that does not name one record created when absent.
    AppliesInvalid,
    /// `declared_by` names a resolver no node registers.
    SourceUnknown(String),
    /// A clause declares `present` beside `cases`, `other_value` or
    /// `declared_by`.
    PresentWithCases,
    /// Two clauses name the same request field.
    FieldDuplicate(String),
    /// The list names no clause.
    ClausesEmpty,
    /// A single mapping, the form read before the list: the item is
    /// re-signed with its clause inside a list.
    ListRequired,
}

impl ClauseRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "service_capability_clause_invalid",
            Self::FieldInvalid => "service_capability_clause_field_invalid",
            Self::CasesEmpty => "service_capability_clause_cases_empty",
            Self::ValueInvalid => "service_capability_clause_value_invalid",
            Self::ValueDuplicate => "service_capability_clause_value_duplicate",
            Self::CapabilityInvalid(_) => "service_capability_clause_capability_invalid",
            Self::WordMissing(_) => "service_capability_clause_word_missing",
            Self::AppliesInvalid => "service_capability_clause_applies_invalid",
            Self::SourceUnknown(_) => "service_capability_clause_source_unknown",
            Self::PresentWithCases => "service_capability_clause_present_with_cases",
            Self::FieldDuplicate(_) => "service_capability_clause_field_duplicate",
            Self::ClausesEmpty => "service_capability_clause_list_empty",
            Self::ListRequired => "service_capability_clause_list_required",
        }
    }
}

impl std::fmt::Display for ClauseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) => {
                write!(f, "service field 'capability_by_value' is invalid: {why}")
            }
            Self::FieldInvalid => write!(
                f,
                "`capability_by_value.request_field` must be a dotted path of named fields"
            ),
            Self::CasesEmpty => {
                write!(f, "`capability_by_value.cases` must list at least one case")
            }
            Self::ValueInvalid => write!(
                f,
                "each case of `capability_by_value` must carry a `value` that is a string or a boolean"
            ),
            Self::ValueDuplicate => {
                write!(
                    f,
                    "`capability_by_value.cases` names one value more than once"
                )
            }
            Self::CapabilityInvalid(found) => write!(
                f,
                "`capability_by_value` names `{found}`, which is neither a capability nor `nothing`"
            ),
            Self::WordMissing(key) => {
                write!(f, "`capability_by_value` must declare `{key}`")
            }
            Self::AppliesInvalid => write!(
                f,
                "`capability_by_value.applies` must be `always`, or `record_named` beside an owner \
                 that names one record and creates it when the request names none"
            ),
            Self::SourceUnknown(resolver) => write!(
                f,
                "`capability_by_value.declared_by` names resolver `{resolver}`, which no value resolver is registered for"
            ),
            Self::PresentWithCases => write!(
                f,
                "a `capability_by_value` clause that declares `present` declares no `cases`, `other_value` or `declared_by`"
            ),
            Self::FieldDuplicate(field) => write!(
                f,
                "two `capability_by_value` clauses name request field `{field}`; one field has one clause"
            ),
            Self::ClausesEmpty => {
                write!(f, "`capability_by_value` must list at least one clause")
            }
            Self::ListRequired => write!(
                f,
                "`capability_by_value` is a single mapping, the form read before the list of clauses: put the clause in a list and re-sign the item"
            ),
        }
    }
}

impl std::error::Error for ClauseRefusal {}

const CLAUSE_KEYS: &[&str] = &[
    "request_field",
    "present",
    "declared_by",
    "applies",
    "cases",
    "other_value",
    "absent",
];
const DECLARED_BY_KEYS: &[&str] = &["resolver", "record_field"];

/// `declared_by`: a resolver name (an identifier) and the record's field.
fn declared_by(value: Option<&Value>) -> Result<Option<DeclaredBy>, ClauseRefusal> {
    let Some(value) = value else {
        return Ok(None);
    };
    let invalid = || {
        ClauseRefusal::Invalid(
            "`declared_by` must be a mapping of `resolver` and `record_field`".to_owned(),
        )
    };
    let map = value.as_object().ok_or_else(invalid)?;
    if map.len() != DECLARED_BY_KEYS.len()
        || map
            .keys()
            .any(|key| !DECLARED_BY_KEYS.contains(&key.as_str()))
    {
        return Err(invalid());
    }
    let resolver = match map.get("resolver") {
        Some(Value::String(name))
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_') =>
        {
            name.clone()
        }
        _ => return Err(invalid()),
    };
    let record_field = match map.get("record_field") {
        Some(Value::String(path)) if crate::service_owner::is_field_path(path) => path.clone(),
        _ => return Err(ClauseRefusal::FieldInvalid),
    };
    Ok(Some(DeclaredBy {
        resolver,
        record_field,
    }))
}
const CASE_KEYS: &[&str] = &["value", "adds", "must_be_named", "refusal_code"];

fn capability(text: &str) -> Result<String, ClauseRefusal> {
    ryeos_runtime::authorizer::Capability::parse(text)
        .map(|_| text.to_owned())
        .map_err(|_| ClauseRefusal::CapabilityInvalid(text.to_owned()))
}

/// A case's `adds`: `nothing` or a capability. A capability here carries no
/// condition; [`case`] adds the case's own.
fn adds(value: Option<&Value>) -> Result<Requires, ClauseRefusal> {
    match value {
        Some(Value::String(text)) if text == "nothing" => Ok(Requires::Nothing),
        Some(Value::String(text)) => {
            capability(text).map(|text| Requires::Capability(Added::plain(&text)))
        }
        Some(_) => Err(ClauseRefusal::Invalid("`adds` must be a string".to_owned())),
        None => Err(ClauseRefusal::Invalid(
            "each case must declare `adds`".to_owned(),
        )),
    }
}

/// `other_value` or `absent`: `refused`, `nothing` or a capability.
fn word(
    map: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Requires, ClauseRefusal> {
    match map.get(key) {
        None => Err(ClauseRefusal::WordMissing(key)),
        Some(Value::String(text)) if text == "refused" => Ok(Requires::Refused),
        Some(value) => adds(Some(value)),
    }
}

fn applies(map: &serde_json::Map<String, Value>) -> Result<Applies, ClauseRefusal> {
    match map.get("applies") {
        None => Err(ClauseRefusal::WordMissing("applies")),
        Some(Value::String(text)) if text == "always" => Ok(Applies::Always),
        Some(Value::String(text)) if text == "record_named" => Ok(Applies::RecordNamed),
        Some(_) => Err(ClauseRefusal::AppliesInvalid),
    }
}

fn case(value: &Value) -> Result<(CaseValue, Requires), ClauseRefusal> {
    let map = value
        .as_object()
        .ok_or_else(|| ClauseRefusal::Invalid("each case must be a mapping".to_owned()))?;
    if let Some(key) = map.keys().find(|key| !CASE_KEYS.contains(&key.as_str())) {
        return Err(ClauseRefusal::Invalid(format!("unknown case key `{key}`")));
    }
    let value = match map.get("value") {
        Some(Value::String(text)) if !text.is_empty() => CaseValue::Text(text.clone()),
        Some(Value::Bool(flag)) => CaseValue::Flag(*flag),
        _ => return Err(ClauseRefusal::ValueInvalid),
    };
    let requires = match adds(map.get("adds"))? {
        Requires::Capability(mut added) => {
            added.must_be_named = match map.get("must_be_named") {
                Some(Value::Bool(flag)) => *flag,
                _ => {
                    return Err(ClauseRefusal::Invalid(
                        "a case that adds a capability must declare `must_be_named` as a boolean"
                            .to_owned(),
                    ));
                }
            };
            added.refusal_code = match map.get("refusal_code") {
                None => None,
                Some(Value::String(code))
                    if !code.is_empty()
                        && code
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte == b'_') =>
                {
                    Some(code.clone())
                }
                Some(_) => {
                    return Err(ClauseRefusal::Invalid(
                        "`refusal_code` must be a lower-case word".to_owned(),
                    ));
                }
            };
            Requires::Capability(added)
        }
        other => {
            if map.contains_key("must_be_named") || map.contains_key("refusal_code") {
                return Err(ClauseRefusal::Invalid(
                    "a case that adds nothing carries no `must_be_named` or `refusal_code`"
                        .to_owned(),
                ));
            }
            other
        }
    };
    Ok((value, requires))
}

/// The item's clauses, in the order it lists them; empty when it declares
/// none.
pub fn extract_capability_by_value(
    metadata_extra: &HashMap<String, Value>,
) -> Result<Vec<CapabilityByValue>, ClauseRefusal> {
    let Some(value) = metadata_extra.get("capability_by_value") else {
        return Ok(Vec::new());
    };
    let items = match value {
        Value::Array(items) => items,
        Value::Object(_) => return Err(ClauseRefusal::ListRequired),
        _ => {
            return Err(ClauseRefusal::Invalid(
                "must be a list of clauses".to_owned(),
            ));
        }
    };
    if items.is_empty() {
        return Err(ClauseRefusal::ClausesEmpty);
    }
    let mut clauses: Vec<CapabilityByValue> = Vec::with_capacity(items.len());
    for item in items {
        let parsed = clause(item)?;
        if clauses
            .iter()
            .any(|seen| seen.request_field == parsed.request_field)
        {
            return Err(ClauseRefusal::FieldDuplicate(parsed.request_field));
        }
        if parsed.declared_by.is_some() && clauses.iter().any(|seen| seen.declared_by.is_some()) {
            return Err(ClauseRefusal::Invalid(
                "one clause at most reads its word from a record (`declared_by`)".to_owned(),
            ));
        }
        clauses.push(parsed);
    }
    Ok(clauses)
}

/// A clause's `present`: a mapping of `adds` (a capability) and
/// `must_be_named`, with an optional `refusal_code`, as a case carries them.
fn present(value: &Value) -> Result<Requires, ClauseRefusal> {
    let map = value.as_object().ok_or_else(|| {
        ClauseRefusal::Invalid(
            "`present` must be a mapping of `adds` and `must_be_named`".to_owned(),
        )
    })?;
    if map.contains_key("value") {
        return Err(ClauseRefusal::Invalid(
            "`present` carries no `value`: the field's existence is what it matches".to_owned(),
        ));
    }
    let mut as_case = map.clone();
    as_case.insert("value".to_owned(), Value::Bool(true));
    match case(&Value::Object(as_case))? {
        (_, Requires::Capability(added)) => Ok(Requires::Capability(added)),
        _ => Err(ClauseRefusal::Invalid(
            "`present` must add a capability".to_owned(),
        )),
    }
}

/// One clause of the list.
fn clause(value: &Value) -> Result<CapabilityByValue, ClauseRefusal> {
    let map = value
        .as_object()
        .ok_or_else(|| ClauseRefusal::Invalid("each clause must be a mapping".to_owned()))?;
    if let Some(key) = map.keys().find(|key| !CLAUSE_KEYS.contains(&key.as_str())) {
        return Err(ClauseRefusal::Invalid(format!("unknown key `{key}`")));
    }
    let request_field = match map.get("request_field") {
        Some(Value::String(path)) if crate::service_owner::is_field_path(path) => path.clone(),
        _ => return Err(ClauseRefusal::FieldInvalid),
    };
    let applies = applies(map)?;
    if let Some(declared) = map.get("present") {
        if ["cases", "other_value", "declared_by"]
            .iter()
            .any(|key| map.contains_key(*key))
        {
            return Err(ClauseRefusal::PresentWithCases);
        }
        return Ok(CapabilityByValue {
            request_field,
            present: Some(present(declared)?),
            declared_by: None,
            applies,
            cases: Vec::new(),
            other_value: Requires::Refused,
            absent: word(map, "absent")?,
        });
    }
    let declared_by = declared_by(map.get("declared_by"))?;
    let items = match map.get("cases") {
        Some(Value::Array(items)) if !items.is_empty() => items,
        Some(Value::Array(_)) | None => return Err(ClauseRefusal::CasesEmpty),
        Some(_) => return Err(ClauseRefusal::Invalid("`cases` must be a list".to_owned())),
    };
    let mut cases: Vec<(CaseValue, Requires)> = Vec::with_capacity(items.len());
    for item in items {
        let (value, requires) = case(item)?;
        if cases.iter().any(|(seen, _)| *seen == value) {
            return Err(ClauseRefusal::ValueDuplicate);
        }
        cases.push((value, requires));
    }
    Ok(CapabilityByValue {
        request_field,
        present: None,
        declared_by,
        applies,
        cases,
        other_value: word(map, "other_value")?,
        absent: word(map, "absent")?,
    })
}

/// Refuses `applies: record_named` beside an owner where it could never be
/// true or never false: only an owner naming one record, created when the
/// request names none, has a request that names it and one that does not.
pub fn check_applies(
    clause: &CapabilityByValue,
    owner: &ServiceOwner,
) -> Result<(), ClauseRefusal> {
    match (clause.applies, owner) {
        (Applies::Always, _) => Ok(()),
        (
            Applies::RecordNamed,
            ServiceOwner::Record {
                when_absent: Some(WhenAbsent::Creates),
                ..
            },
        ) => Ok(()),
        (Applies::RecordNamed, _) => Err(ClauseRefusal::AppliesInvalid),
    }
}

/// The item's clauses, each checked against its owner: what service
/// admission and the start-up catalog check both run. The start-up check
/// also refuses a `declared_by` resolver the node does not register, with
/// [`check_declared_by`].
pub fn admitted_capability_by_value(
    metadata_extra: &HashMap<String, Value>,
    owner: &ServiceOwner,
) -> Result<Vec<CapabilityByValue>, ClauseRefusal> {
    let clauses = extract_capability_by_value(metadata_extra)?;
    for clause in &clauses {
        check_applies(clause, owner)?;
    }
    Ok(clauses)
}

/// Refuses a clause whose `declared_by` names a resolver `resolvers` does not
/// register.
pub fn check_declared_by(
    clause: &CapabilityByValue,
    resolvers: &crate::value_resolvers::ValueResolvers,
) -> Result<(), ClauseRefusal> {
    match &clause.declared_by {
        Some(source) if resolvers.get(&source.resolver).is_none() => {
            Err(ClauseRefusal::SourceUnknown(source.resolver.clone()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "service_capability_clause_tests.rs"]
mod tests;
