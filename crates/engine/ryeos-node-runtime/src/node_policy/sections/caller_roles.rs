//! The roles a caller acts under when the node holds no grant of its own for
//! it: the role of a caller with no key (the anonymous identity), and, per
//! path, the role an unknown key is given.
//!
//! - `no_key` names the role of the anonymous identity: what a request that
//!   carries no key may reach. The gate judges such a request as a caller whose
//!   grant is that role, read from the live generation on each request.
//! - `unknown_key` names, for each path a key the node does not know yet
//!   arrives by, the role it is given: `token` (a one-time admission token,
//!   whose role must be this one or one that holds no more), `listed`
//!   (self-enrolment of a key whose owner the node lists) and `open` (a key's
//!   first signed request). `null` means the path gives no role.
//!
//! Every field is stated: there is no code default and no built-in list. A
//! body that leaves a field out is refused `caller_roles_field_missing`, naming
//! it. Whether a named role is a role installed on the node is judged where
//! the node's items are loaded, not here.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "caller_roles";
pub const CURRENT_SCHEMA: u32 = 1;
/// The refusal for a body that leaves out a field.
pub const FIELD_MISSING: &str = "caller_roles_field_missing";
/// The refusal for a field whose role name is not a role name.
pub const ROLE_NAME_INVALID: &str = "caller_role_name_invalid";
/// Longest role name the section accepts.
pub const MAX_ROLE_NAME_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerRolesPolicy {
    pub schema: u32,
    /// The role of a caller with no key.
    pub no_key: String,
    /// The role an unknown key is given, per path.
    pub unknown_key: UnknownKeyRoles,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnknownKeyRoles {
    /// A one-time admission token's ceiling: the role a token may name is
    /// this one or one that holds no more. `None`: no token admits a key.
    pub token: Option<String>,
    /// A key whose owner the node's self-enrolment lists. `None`: none
    /// enrols.
    pub listed: Option<String>,
    /// A key's first signed request. `None`: no first contact is given a
    /// grant.
    pub open: Option<String>,
}

/// The paths an unknown key arrives by, in the body's order.
pub const UNKNOWN_KEY_PATHS: [&str; 3] = ["token", "listed", "open"];

fn role_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ROLE_NAME_BYTES
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Every field the body must state, as a JSON pointer, checked before the
/// body is read so that a field left out is named rather than read as `null`.
fn require_every_field(body: &Value) -> anyhow::Result<()> {
    let mut fields = vec!["/schema", "/no_key", "/unknown_key"];
    if body.pointer("/unknown_key").is_some() {
        fields.extend([
            "/unknown_key/token",
            "/unknown_key/listed",
            "/unknown_key/open",
        ]);
    }
    for field in fields {
        if body.pointer(field).is_none() {
            bail!("{FIELD_MISSING}: node caller_roles policy does not state `{field}`");
        }
    }
    Ok(())
}

impl CallerRolesPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != CURRENT_SCHEMA {
            bail!("node caller_roles policy schema is not current");
        }
        for (field, name) in self.named_roles() {
            if !role_name_ok(name) {
                bail!(
                    "{ROLE_NAME_INVALID}: node caller_roles policy `{field}` names {name:?}, \
                     not a role name"
                );
            }
        }
        Ok(())
    }

    /// Each role the section names, with the field that names it.
    pub fn named_roles(&self) -> Vec<(&'static str, &str)> {
        let UnknownKeyRoles {
            token,
            listed,
            open,
        } = &self.unknown_key;
        let mut named = vec![("no_key", self.no_key.as_str())];
        for (field, role) in [
            ("unknown_key.token", token),
            ("unknown_key.listed", listed),
            ("unknown_key.open", open),
        ] {
            if let Some(role) = role {
                named.push((field, role.as_str()));
            }
        }
        named
    }
}

impl TypedNodePolicy for CallerRolesPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct CallerRolesPolicySection;

impl NodePolicySection for CallerRolesPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        Ok(Arc::new(read(body)?))
    }
}

/// The body read and checked as this section.
pub fn read(body: &Value) -> anyhow::Result<CallerRolesPolicy> {
    require_every_field(body)?;
    let record: CallerRolesPolicy =
        serde_json::from_value(body.clone()).context("parse node caller_roles policy")?;
    record.validate()?;
    Ok(record)
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<CallerRolesPolicy> {
    read(body).ok()
}

/// Whether `body` reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section whose roles reach nothing: no unknown key is given a
/// role. The anonymous identity's role must still be named; `none` is the name
/// a node uses for a role it installs empty.
pub fn grants_nothing() -> Value {
    serde_json::json!({
        "schema": CURRENT_SCHEMA,
        "no_key": "none",
        "unknown_key": {"token": null, "listed": null, "open": null},
    })
}

/// Whether `candidate` can give more than `base`. The section names roles, not
/// what they hold, so any role it names in place of another, or where `base`
/// names none, is judged wider; only a path turned off (a role replaced by
/// `null`) or nothing changed is not. A body that does not read as the current
/// schema is judged wider; [`parses`] tells that case apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    // Every field is named, so a field added to the section is a compile error
    // here until it is given a rule.
    let CallerRolesPolicy {
        schema: _,
        no_key: base_no_key,
        unknown_key:
            UnknownKeyRoles {
                token: base_token,
                listed: base_listed,
                open: base_open,
            },
    } = &base;
    let CallerRolesPolicy {
        schema: _,
        no_key,
        unknown_key:
            UnknownKeyRoles {
                token,
                listed,
                open,
            },
    } = &candidate;
    no_key != base_no_key
        || [
            (base_token, token),
            (base_listed, listed),
            (base_open, open),
        ]
        .into_iter()
        .any(|(base, candidate)| candidate.is_some() && candidate != base)
}

#[cfg(test)]
#[path = "caller_roles_tests.rs"]
mod tests;
