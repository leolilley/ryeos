//! What dropping the entries past a break would undo, entry by entry, and the
//! step that records each change again.
//!
//! An entry's effects are the files its act recorded putting, removing or
//! replacing as a directory (the act applier's `files`), and, for the grant
//! acts that record no file, its kind. Each file is placed by where it lies
//! under the app root ([`Area`]), and every place is matched by name, so a
//! new place is a compile error here until it is given a step. A place or
//! kind the repair does not model refuses the repair rather than guessing.

use std::path::Path;

use serde::Serialize;

use super::Entry;
use super::node_policies::NODE_POLICIES_DIR;
use crate::act_applier::{GENESIS_GRANT_KIND, ROTATE_KIND, TOP_UP_KIND};

/// Where a file an act changed lies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "area", rename_all = "snake_case")]
pub enum Area {
    /// One grant file in the grants directory, by its key.
    Grant { key: String },
    /// The grants directory replaced whole (an authorization reset).
    Grants,
    /// A revocation record beside the grants directory.
    Revocation,
    /// A role file in the node's own space.
    NodeRole { name: String },
    /// The node policy generation.
    NodePolicies,
    /// Anywhere else.
    Other,
}

impl Area {
    pub fn of(file: &Path) -> Self {
        let grants = super::grant_keep::grants_dir();
        let revoked = crate::grant_revocation::revocations_dir(&grants);
        if file == grants {
            Self::Grants
        } else if file.parent() == Some(grants.as_path()) {
            Self::Grant {
                key: format!(
                    "fp:{}",
                    file.file_stem()
                        .map(|stem| stem.to_string_lossy())
                        .unwrap_or_default()
                ),
            }
        } else if file.starts_with(&revoked) {
            Self::Revocation
        } else if let Some(name) = super::node_roles::recorded_role_file(file) {
            Self::NodeRole { name }
        } else if file.starts_with(NODE_POLICIES_DIR) {
            Self::NodePolicies
        } else {
            Self::Other
        }
    }
}

/// How an act changed a file, as it recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChange {
    Put,
    Remove,
    Tree,
}

impl FileChange {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "put" => Some(Self::Put),
            "remove" => Some(Self::Remove),
            "tree" => Some(Self::Tree),
            _ => None,
        }
    }
}

/// One change a dropped entry made, and what records it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DroppedEffect {
    pub file: Option<String>,
    #[serde(flatten)]
    pub area: Area,
    pub change: Option<FileChange>,
    /// What the operator does after the repair.
    pub step: String,
    /// Why the repair cannot model it, when it cannot.
    pub no_repair: Option<&'static str>,
}

/// One dropped line and its effects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DroppedAct {
    pub offset: u64,
    pub seq: Option<u64>,
    pub kind: Option<String>,
    pub effects: Vec<DroppedEffect>,
}

/// The effect of `change` on a file in `area`.
fn effect(file: Option<String>, area: Area, change: Option<FileChange>) -> DroppedEffect {
    let (step, no_repair): (String, Option<&'static str>) = match (&area, change) {
        (Area::Grant { key }, Some(FileChange::Put) | None) => (
            format!(
                "the grant file for {key} is no longer logged and the start refuses it: withdraw it and issue it again with its own verb (authorize-client for a client key, self-enrol for an enrolled key)"
            ),
            None,
        ),
        (Area::Grant { key }, Some(FileChange::Remove)) => (
            format!("the grant for {key} stays ended: issue it again if it should stand"),
            None,
        ),
        (Area::Grant { .. }, Some(FileChange::Tree)) | (Area::Grants, _) => (
            "the grants directory was replaced whole: initialise the node's authorization again"
                .to_owned(),
            Some("authority_log_repair_grants_replaced"),
        ),
        (Area::Revocation, _) => (
            "the revocation record stays on the volume and keeps refusing its grant; withdraw the grant again so the log records it".to_owned(),
            None,
        ),
        (Area::NodeRole { name }, _) => (
            format!(
                "the role file {name} is no longer logged and the start refuses it: sign it with `ryeos node sign-edit`, or put back the logged copy"
            ),
            None,
        ),
        (Area::NodePolicies, _) => (
            "the policy generation is no longer logged: apply it again with `ryeos node policy-apply`"
                .to_owned(),
            None,
        ),
        (Area::Other, _) => (
            "a file this repair does not model".to_owned(),
            Some("authority_log_repair_unmodelled_file"),
        ),
    };
    DroppedEffect {
        file,
        area,
        change,
        step,
        no_repair,
    }
}

/// What `entry`, if it parsed, would lose by being dropped.
pub fn dropped_act(offset: u64, entry: Option<&Entry>) -> DroppedAct {
    let Some(entry) = entry else {
        return DroppedAct {
            offset,
            seq: None,
            kind: None,
            effects: vec![DroppedEffect {
                file: None,
                area: Area::Other,
                change: None,
                step: "the line does not parse, so what it changed, if anything, is not known"
                    .to_owned(),
                no_repair: Some("authority_log_repair_line_unknown"),
            }],
        };
    };
    let kind = entry.envelope.kind.as_str();
    let mut effects = Vec::new();
    let refused_kind = match kind {
        GENESIS_GRANT_KIND => Some((
            "authority_log_break_in_genesis",
            "initialise the node again",
        )),
        TOP_UP_KIND => Some((
            "authority_log_repair_drops_top_up",
            "a first-holder top-up cannot be dropped and recorded again by this repair",
        )),
        ROTATE_KIND => Some((
            "authority_log_repair_drops_rotation",
            "a grant rotation cannot be dropped and recorded again by this repair",
        )),
        _ => None,
    };
    if let Some((code, step)) = refused_kind {
        effects.push(DroppedEffect {
            file: None,
            area: Area::Other,
            change: None,
            step: step.to_owned(),
            no_repair: Some(code),
        });
    }
    let files = entry
        .body
        .as_ref()
        .and_then(|body| body.act.get("files"))
        .and_then(|files| files.as_array());
    match files {
        Some(files) => {
            for file in files {
                let path = file.get("file").and_then(|path| path.as_str());
                let change = file
                    .get("change")
                    .and_then(|change| change.as_str())
                    .and_then(FileChange::parse);
                let area = path.map_or(Area::Other, |path| Area::of(Path::new(path)));
                effects.push(effect(path.map(str::to_owned), area, change));
            }
        }
        None => {
            for (key, after) in super::grant_keep::grant_changes(entry) {
                let change = Some(match after {
                    Some(_) => FileChange::Put,
                    None => FileChange::Remove,
                });
                effects.push(effect(None, Area::Grant { key }, change));
            }
        }
    }
    if entry.body.is_none() {
        effects.push(DroppedEffect {
            file: None,
            area: Area::Other,
            change: None,
            step: "the entry's body was already trimmed, so what it changed is not known"
                .to_owned(),
            no_repair: Some("authority_log_repair_body_unknown"),
        });
    }
    DroppedAct {
        offset,
        seq: Some(entry.envelope.seq),
        kind: Some(kind.to_owned()),
        effects,
    }
}

#[cfg(test)]
#[path = "dropped_tests.rs"]
mod tests;
