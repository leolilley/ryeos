//! The node policy generation files the log's head records.
//!
//! Every policy member is node-signed, so a signature alone cannot tell the
//! generation in force from an older one the node also signed. Each head the
//! node signs therefore records the policy directory's files as its acts
//! leave them, by name and digest, carried from head to head as the role
//! files are ([`super::node_roles`]): a policy act's entry names each file
//! of the generation it publishes, and the disk is read only for a log's
//! first head and for a head signed before the log recorded policies. A
//! start compares the directory with the verified head.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;

/// Where the node policy generation lives under the app root.
pub const NODE_POLICIES_DIR: &str = ".ryeos/node/policies";

/// The policy files under `app_root` by name and digest, for a log's first
/// head or a head signed before the log recorded policies: the only reads
/// of the disk.
pub(super) fn node_policies_at_first_head(app_root: &Path) -> Result<BTreeMap<String, String>> {
    Ok(crate::act_applier::tree_members(&app_root.join(NODE_POLICIES_DIR))?.unwrap_or_default())
}

/// `policies` after the policy changes `entries` record: a directory put in
/// place states its files as the entry's `members`; one removed leaves none;
/// a single file under the directory is put at its `after` digest or
/// removed when `after` is null.
pub(super) fn carry<'a>(
    mut policies: BTreeMap<String, String>,
    entries: impl Iterator<Item = &'a super::Entry>,
) -> BTreeMap<String, String> {
    let directory = Path::new(NODE_POLICIES_DIR);
    for entry in entries {
        let Some(files) = entry
            .body
            .as_ref()
            .and_then(|body| body.act.get("files"))
            .and_then(|files| files.as_array())
        else {
            continue;
        };
        for file in files {
            let Some(path) = file.get("file").and_then(|path| path.as_str()) else {
                continue;
            };
            let path = Path::new(path);
            let after = file.get("after").and_then(|after| after.as_str());
            if path == directory {
                policies = match (after, file.get("members")) {
                    (None, _) => BTreeMap::new(),
                    (Some(_), Some(members)) => {
                        serde_json::from_value(members.clone()).unwrap_or_default()
                    }
                    // A directory put in place without its files named
                    // states nothing the start could trust.
                    (Some(_), None) => BTreeMap::new(),
                };
                continue;
            }
            if path.parent() != Some(directory) {
                continue;
            }
            let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
            else {
                continue;
            };
            match after {
                Some(after) => {
                    policies.insert(name, after.to_owned());
                }
                None => {
                    policies.remove(&name);
                }
            }
        }
    }
    policies
}
