//! The role files a bundle install changes, and the judgement they need.
//!
//! A bundle's role counts under its publisher's trust and is read live at
//! every check, so an install that adds, rewrites or removes one changes what
//! every holder of that role gets. The install path computes the change once
//! ([`role_changes`]) on its own copy of the incoming tree against the copy
//! installed now, by the digest of each file's exact bytes. A change is made
//! only by an installer holding the node's role-change capability at scope
//! any, by an entry naming it exactly ([`judge_role_changes`]), the same capability a stopped node's own
//! role edit needs, and the install's logged act carries the list. The
//! staged apply's plan reads the same function, so what a person is shown is
//! what is logged.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

use super::Installer;
use crate::act_applier::{ActRefusal, ROLE_CHANGE_OPERATION};
use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
use ryeos_runtime::grant_check::{Scope, Target};

/// Where a bundle's role items sit under its root.
pub const BUNDLE_ROLES_DIR: &str = ".ryeos/node/roles";

/// The typed refusal of an install that changes a role for an installer who
/// does not hold the role-change capability at scope any.
pub const ROLE_CHANGE_NOT_AUTHORIZED: &str = "bundle_role_change_not_authorized";

/// The field of a `bundle_install` act that lists the role files it changed.
pub const ROLES_FIELD: &str = "roles";

/// A role file is small; anything larger is not one.
const ROLE_FILE_MAX_BYTES: u64 = 1024 * 1024;

/// The capability that changes the node's roles: the stopped-node role
/// edit's scope, which the last-holder check counts as the `change_roles`
/// power. It counts only with the `local_socket` fact.
pub fn role_change_capability() -> String {
    format!(
        "{}{ROLE_CHANGE_OPERATION}",
        crate::identity::OFFLINE_OPERATION_SCOPE_PREFIX
    )
}

/// How one role file changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleChangeKind {
    Added,
    Changed,
    Removed,
}

/// One role file an install changes: its file name under the bundle's role
/// directory and the digests of its exact bytes before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleChange {
    pub role: String,
    pub change: RoleChangeKind,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// The role files directly under `bundle_root`'s role directory, by file
/// name, each with the digest of its exact bytes. A bundle with no role
/// directory has none. An entry that is not a regular file is refused,
/// naming it, because a role is read only from a regular file.
pub fn role_files(bundle_root: &Path) -> Result<BTreeMap<String, String>> {
    let dir = bundle_root.join(BUNDLE_ROLES_DIR);
    let mut files = BTreeMap::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(error) => {
            return Err(error).with_context(|| format!("read role directory {}", dir.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("read role directory {}", dir.display()))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry
            .file_type()
            .with_context(|| format!("read role entry {}", path.display()))?;
        if !kind.is_file() {
            bail!(
                "role entry `{name}` in {} is not a regular file",
                dir.display()
            );
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(&path, ROLE_FILE_MAX_BYTES)
            .with_context(|| format!("read role file {}", path.display()))?;
        files.insert(name, lillux::cas::sha256_hex(&bytes));
    }
    Ok(files)
}

/// The role files `incoming` adds, rewrites or removes against `installed`
/// (none for a bundle not installed yet, so each role it carries is added),
/// in file-name order.
pub fn role_changes(installed: Option<&Path>, incoming: &Path) -> Result<Vec<RoleChange>> {
    let before = match installed {
        Some(root) => role_files(root)?,
        None => BTreeMap::new(),
    };
    let after = role_files(incoming)?;
    let mut names: Vec<&String> = before.keys().chain(after.keys()).collect();
    names.sort();
    names.dedup();
    Ok(names
        .into_iter()
        .filter_map(|name| {
            let (was, now) = (before.get(name), after.get(name));
            let change = match (was, now) {
                (None, Some(_)) => RoleChangeKind::Added,
                (Some(_), None) => RoleChangeKind::Removed,
                (Some(was), Some(now)) if was != now => RoleChangeKind::Changed,
                _ => return None,
            };
            Some(RoleChange {
                role: name.clone(),
                change,
                before: was.cloned(),
                after: now.cloned(),
            })
        })
        .collect())
}

/// Judge `installer` for `changes` by the one check: any change needs the
/// role-change capability at scope any, held by an entry naming it exactly.
/// A wildcard never meets it, as it never meets the stop: it would void the
/// first holder's entry's conditions (kept, from this node's own machine).
/// Refused with
/// [`ROLE_CHANGE_NOT_AUTHORIZED`], naming each role and the capability.
pub fn judge_role_changes(installer: &Installer, changes: &[RoleChange]) -> Result<(), ActRefusal> {
    if changes.is_empty() {
        return Ok(());
    }
    let capability = role_change_capability();
    let checked = Authorizer::new().check(
        &installer.grant,
        &AuthorizationPolicy::require_all_exact(&[capability.as_str()]),
        &Target::undeclared(),
    );
    let why = match &checked {
        Ok(proof) if proof.scope_of(&capability) == Some(&Scope::Any) => return Ok(()),
        Ok(proof) => format!(
            "held only at scope {}",
            proof.scope_of(&capability).map_or("none", Scope::label)
        ),
        Err(refusal) => refusal.to_string(),
    };
    let roles = changes
        .iter()
        .map(|change| format!("`{}` ({})", change.role, change.label()))
        .collect::<Vec<_>>()
        .join(", ");
    Err(ActRefusal::Refused {
        code: ROLE_CHANGE_NOT_AUTHORIZED,
        detail: format!(
            "the install changes roles {roles}, which needs `{capability}` at scope any; the \
             installer {} does not hold it ({why}). A role change is made from this node's \
             own machine, by a holder of that capability",
            installer.identity
        ),
    })
}

impl RoleChange {
    fn label(&self) -> &'static str {
        match self.change {
            RoleChangeKind::Added => "added",
            RoleChangeKind::Changed => "changed",
            RoleChangeKind::Removed => "removed",
        }
    }
}

#[cfg(test)]
#[path = "roles_tests.rs"]
mod tests;
