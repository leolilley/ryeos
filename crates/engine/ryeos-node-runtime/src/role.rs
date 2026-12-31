//! A role: a named set of capabilities, read from its signed item under
//! `node/roles/` at each check and never kept past it, so a changed role
//! changes what its holders may do on the next request.
//!
//! This module reads one role item's body and validates every field; the
//! name comes from the item's file name under the same rule a grant's role
//! names follow.

use std::collections::BTreeMap;

use crate::condition::Condition;
use crate::grant_body::{GrantScope, validate_role_name};

/// A role item field that is missing, unknown or malformed, named by its
/// path in the item (for example `capabilities[1].scope` or `limits.x`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("role field `{field}` {problem}")]
pub struct RoleFieldError {
    pub field: String,
    pub problem: String,
}

impl RoleFieldError {
    pub(crate) fn new(field: impl Into<String>, problem: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            problem: problem.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        "role_field_invalid"
    }
}

/// How long a grant made under the role lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleLifetime {
    /// No lapse: the word `none`.
    None,
    /// This many seconds from when the grant is made.
    Secs(u64),
}

/// One capability a role gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCapability {
    pub name: String,
    pub scope: GrantScope,
    pub conditions: Vec<Condition>,
    /// Whether a holder may pass this capability on. Absent: no.
    pub pass_on: bool,
    /// How many hops down a chain it may be passed on. Absent: no cap.
    pub max_hops: Option<u64>,
}

/// A role as its item says now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub capabilities: Vec<RoleCapability>,
    /// Named limits; each name is declared by what reads it.
    pub limits: BTreeMap<String, u64>,
    /// Whether a grant under the role must carry an expiry.
    pub expiry_required: bool,
    pub lifetime: Option<RoleLifetime>,
    /// How many days before a grant's end the ending act must be made. Zero
    /// means zero: no notice is required.
    pub notice_before_end_days: u64,
    /// How many days after the instant a grant ends the holder keeps what the
    /// leaver role gives. Zero means the access stops with the grant.
    pub data_period_days: u64,
    /// Whether an act may end a grant with less notice than
    /// `notice_before_end_days`. A revocation for compromise needs no such
    /// allowance.
    pub allow_short_notice_end: bool,
    /// The role a holder keeps from the end of a grant until the data period
    /// ends.
    pub leaver_role: LeaverRole,
}

/// What a role names as the role its holders keep after a grant ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaverRole {
    /// The word `none`: a role that is not a person's, which leaves nothing.
    None,
    /// The name of a role item whose own leaver role is `none`.
    Named(String),
}

const ROLE_KEYS: &[&str] = &[
    "capabilities",
    "limits",
    "expiry_required",
    "lifetime_secs",
    "notice_before_end_days",
    "data_period_days",
    "allow_short_notice_end",
    "leaver_role",
];
const CAPABILITY_KEYS: &[&str] = &["name", "scope", "conditions", "pass_on", "max_hops"];

/// The limit names a role may carry: each is declared by the reader that
/// uses it. A role item naming another is refused when it is read for use,
/// so a misspelt limit cannot pass for a missing one.
pub const DECLARED_LIMITS: &[&str] = &[
    crate::issued_grant_lifetime::ISSUED_GRANTS_CAP_LIMIT,
    crate::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT,
    crate::own_bundle_limits::OWN_BUNDLES_MAX_BYTES_LIMIT,
    crate::own_bundle_limits::OWN_BUNDLES_MAX_COUNT_LIMIT,
    crate::node_policy::sections::self_enrolment::RENEW_BEFORE_LIMIT,
    crate::remote_delegation::DELEGATION_LIFETIME_LIMIT,
    crate::role_gate::OPEN_GRANTS_PER_WINDOW_LIMIT,
    crate::role_gate::OPEN_GRANTS_WINDOW_SECS_LIMIT,
];

impl Role {
    /// Refuse a limit no reader declares.
    pub fn refuse_undeclared_limits(&self) -> Result<(), RoleFieldError> {
        match self
            .limits
            .keys()
            .find(|name| !DECLARED_LIMITS.contains(&name.as_str()))
        {
            None => Ok(()),
            Some(name) => Err(RoleFieldError::new(
                format!("limits.{name}"),
                "is a limit no reader declares",
            )),
        }
    }

    /// How long after a recorded end the node keeps what the grant covered,
    /// in seconds.
    pub fn data_period_secs(&self) -> u64 {
        self.data_period_days.saturating_mul(86_400)
    }

    /// A role named `name` that gives nothing: how a role counts where roles
    /// are not read, such as an offline operation's issuer chain.
    pub fn holding_nothing(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            capabilities: Vec::new(),
            limits: BTreeMap::new(),
            expiry_required: false,
            lifetime: None,
            notice_before_end_days: 0,
            data_period_days: 0,
            allow_short_notice_end: false,
            leaver_role: LeaverRole::None,
        }
    }

    /// Read the role named `name` (its item's file name) from the item body.
    pub fn parse(name: &str, body: &serde_yaml::Value) -> Result<Self, RoleFieldError> {
        validate_role_name(name).map_err(|problem| RoleFieldError::new("name", problem))?;
        let map = body
            .as_mapping()
            .ok_or_else(|| RoleFieldError::new("(item)", "must be a mapping"))?;
        known_keys(map, ROLE_KEYS, "")?;
        let capabilities = match map.get("capabilities") {
            None => return Err(RoleFieldError::new("capabilities", "is missing")),
            Some(value) => value
                .as_sequence()
                .ok_or_else(|| RoleFieldError::new("capabilities", "must be a list"))?
                .iter()
                .enumerate()
                .map(|(index, entry)| capability(index, entry))
                .collect::<Result<Vec<_>, _>>()?,
        };
        let names: Vec<&str> = capabilities.iter().map(|c| c.name.as_str()).collect();
        if let Some(index) = (0..names.len()).find(|&i| names[..i].contains(&names[i])) {
            return Err(RoleFieldError::new(
                format!("capabilities[{index}].name"),
                "names a capability the role already gives",
            ));
        }
        let expiry_required = match map.get("expiry_required") {
            None => return Err(RoleFieldError::new("expiry_required", "is missing")),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| RoleFieldError::new("expiry_required", "must be true or false"))?,
        };
        let limits = match map.get("limits") {
            None => BTreeMap::new(),
            Some(value) => limits(value)?,
        };
        let lifetime = map.get("lifetime_secs").map(lifetime).transpose()?;
        let notice_before_end_days = days(map, "notice_before_end_days")?;
        let data_period_days = days(map, "data_period_days")?;
        let allow_short_notice_end = match map.get("allow_short_notice_end") {
            None => return Err(RoleFieldError::new("allow_short_notice_end", "is missing")),
            Some(value) => value.as_bool().ok_or_else(|| {
                RoleFieldError::new("allow_short_notice_end", "must be true or false")
            })?,
        };
        let leaver_role = match map.get("leaver_role") {
            None => return Err(RoleFieldError::new("leaver_role", "is missing")),
            Some(value) => {
                let text = value.as_str().ok_or_else(|| {
                    RoleFieldError::new("leaver_role", "must be a role name or none")
                })?;
                if text == "none" {
                    LeaverRole::None
                } else {
                    validate_role_name(text)
                        .map_err(|problem| RoleFieldError::new("leaver_role", problem))?;
                    LeaverRole::Named(text.to_owned())
                }
            }
        };
        Ok(Self {
            name: name.to_owned(),
            capabilities,
            limits,
            expiry_required,
            lifetime,
            notice_before_end_days,
            data_period_days,
            allow_short_notice_end,
            leaver_role,
        })
    }
}

/// A required whole number of days; zero is a value, absent is refused.
fn days(map: &serde_yaml::Mapping, field: &str) -> Result<u64, RoleFieldError> {
    map.get(field)
        .ok_or_else(|| RoleFieldError::new(field, "is missing"))?
        .as_u64()
        .ok_or_else(|| RoleFieldError::new(field, "must be a whole number of days, zero or more"))
}

fn known_keys(
    map: &serde_yaml::Mapping,
    allowed: &[&str],
    prefix: &str,
) -> Result<(), RoleFieldError> {
    for key in map.keys() {
        let key = key
            .as_str()
            .ok_or_else(|| RoleFieldError::new(format!("{prefix}(key)"), "must be text"))?;
        if !allowed.contains(&key) {
            return Err(RoleFieldError::new(
                format!("{prefix}{key}"),
                "is not a role field",
            ));
        }
    }
    Ok(())
}

fn capability(index: usize, entry: &serde_yaml::Value) -> Result<RoleCapability, RoleFieldError> {
    let at = |part: &str| format!("capabilities[{index}].{part}");
    let map = entry.as_mapping().ok_or_else(|| {
        RoleFieldError::new(format!("capabilities[{index}]"), "must be a mapping")
    })?;
    known_keys(map, CAPABILITY_KEYS, &format!("capabilities[{index}]."))?;
    let name = map
        .get("name")
        .ok_or_else(|| RoleFieldError::new(at("name"), "is missing"))?
        .as_str()
        .ok_or_else(|| RoleFieldError::new(at("name"), "must be text"))?
        .to_owned();
    ryeos_runtime::authorizer::validate_scope_pattern(&name)
        .map_err(|problem| RoleFieldError::new(at("name"), problem))?;
    let scope = scope(
        map.get("scope")
            .ok_or_else(|| RoleFieldError::new(at("scope"), "is missing"))?,
    )
    .map_err(|problem| RoleFieldError::new(at("scope"), problem))?;
    if let GrantScope::NamedOwners(owners) = &scope
        && owners.is_empty()
    {
        return Err(RoleFieldError::new(
            at("scope.named_owners"),
            "must name at least one owner",
        ));
    }
    let conditions = match map.get("conditions") {
        None => Vec::new(),
        Some(value) => {
            let list = value
                .as_sequence()
                .ok_or_else(|| RoleFieldError::new(at("conditions"), "must be a list"))?;
            let mut conditions = Vec::with_capacity(list.len());
            for (position, item) in list.iter().enumerate() {
                let field = at(&format!("conditions[{position}]"));
                let condition: Condition =
                    serde_yaml::from_value(item.clone()).map_err(|error| {
                        RoleFieldError::new(&field, format!("is not a condition: {error}"))
                    })?;
                condition
                    .validate()
                    .map_err(|problem| RoleFieldError::new(&field, problem))?;
                conditions.push(condition);
            }
            conditions
        }
    };
    let pass_on = match map.get("pass_on") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| RoleFieldError::new(at("pass_on"), "must be true or false"))?,
    };
    let max_hops = match map.get("max_hops") {
        None => None,
        Some(value) => Some(value.as_u64().ok_or_else(|| {
            RoleFieldError::new(at("max_hops"), "must be a non-negative integer")
        })?),
    };
    Ok(RoleCapability {
        name,
        scope,
        conditions,
        pass_on,
        max_hops,
    })
}

/// `any`, `own`, or `{named_owners: [<principal id>, ...]}`, the same forms
/// a grant's capability scope takes.
fn scope(value: &serde_yaml::Value) -> Result<GrantScope, String> {
    match value {
        serde_yaml::Value::String(word) if word == "any" => Ok(GrantScope::Any),
        serde_yaml::Value::String(word) if word == "own" => Ok(GrantScope::Own),
        serde_yaml::Value::Mapping(map) if map.len() == 1 => {
            let owners = map
                .get("named_owners")
                .ok_or_else(|| "must be `any`, `own` or `named_owners`".to_owned())?;
            serde_yaml::from_value(owners.clone())
                .map(GrantScope::NamedOwners)
                .map_err(|error| format!("named_owners is not a list of principal ids: {error}"))
        }
        _ => Err("must be `any`, `own` or `named_owners`".to_owned()),
    }
}

fn limits(value: &serde_yaml::Value) -> Result<BTreeMap<String, u64>, RoleFieldError> {
    let map = value
        .as_mapping()
        .ok_or_else(|| RoleFieldError::new("limits", "must be a mapping of names to numbers"))?;
    let mut limits = BTreeMap::new();
    for (key, limit) in map {
        let key = key
            .as_str()
            .ok_or_else(|| RoleFieldError::new("limits", "names must be text"))?;
        if key.is_empty() {
            return Err(RoleFieldError::new("limits", "names must not be empty"));
        }
        let limit = limit.as_u64().ok_or_else(|| {
            RoleFieldError::new(format!("limits.{key}"), "must be a non-negative integer")
        })?;
        limits.insert(key.to_owned(), limit);
    }
    Ok(limits)
}

fn lifetime(value: &serde_yaml::Value) -> Result<RoleLifetime, RoleFieldError> {
    if value.as_str() == Some("none") {
        return Ok(RoleLifetime::None);
    }
    match value.as_u64() {
        Some(secs) if secs > 0 => Ok(RoleLifetime::Secs(secs)),
        _ => Err(RoleFieldError::new(
            "lifetime_secs",
            "must be a positive number of seconds or `none`",
        )),
    }
}

#[cfg(test)]
#[path = "role_tests.rs"]
mod tests;
