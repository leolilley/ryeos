//! Which entries retention must not lose: the newest entry of every grant
//! that is still in force. A grant is named by its key, not by the identity
//! that holds it, so a second key or a role change on the same identity keeps
//! the first key's entry. A grant whose newest entry ends it keeps nothing.

use std::collections::BTreeMap;

use anyhow::Result;

use std::path::Path;

use super::{Entry, Retained};
use crate::act_applier::{GENESIS_GRANT_KIND, GRANT_ISSUE_KIND, GRANT_WITHDRAW_KIND};

/// Where a node keeps its grant files, relative to the app root: the path
/// the node's own layout builds, so the writers and this reader cannot drift.
pub(super) fn grants_dir() -> std::path::PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(std::path::PathBuf::new()).authorized_keys_dir()
}

/// What an entry did to one grant: the key, and the digest of the grant file
/// it put, or none when it removed the file.
type Change<'a> = (String, Option<String>);

/// The grants an entry changed. An entry that put or removed a file in the
/// grants directory changed that grant, whatever its kind, so a new kind of
/// act is kept without an edit here. An entry that records no files is judged
/// by its kind, as the genesis entries and the withdrawal are.
pub(super) fn grant_changes(entry: &Entry) -> Vec<Change<'_>> {
    let Some(body) = entry.body.as_ref() else {
        return Vec::new();
    };
    if let Some(files) = body.act.get("files").and_then(|files| files.as_array()) {
        let directory = grants_dir();
        let changes: Vec<Change<'_>> = files
            .iter()
            .filter_map(|file| {
                let path = Path::new(file.get("file")?.as_str()?);
                if path.parent() != Some(directory.as_path()) {
                    return None;
                }
                let key = format!("fp:{}", path.file_stem()?.to_str()?);
                let after = match file.get("change")?.as_str()? {
                    "put" => Some(file.get("after")?.as_str()?.to_owned()),
                    _ => None,
                };
                Some((key, after))
            })
            .collect();
        if !changes.is_empty() {
            return changes;
        }
    }
    let Some(key) = body.act.get("key").and_then(|key| key.as_str()) else {
        return Vec::new();
    };
    match entry.envelope.kind.as_str() {
        GENESIS_GRANT_KIND | GRANT_ISSUE_KIND => vec![(key.to_owned(), body.after.clone())],
        GRANT_WITHDRAW_KIND => vec![(key.to_owned(), None)],
        _ => Vec::new(),
    }
}

/// The newest entry of each grant in force: the `carried` ones from the last
/// checkpoint first, then `entries` oldest to newest, a newer entry replacing
/// an older one and a removal ending it.
pub(super) fn grants_in_force(
    carried: &[Retained],
    entries: &[Entry],
) -> Result<BTreeMap<String, Retained>> {
    let mut kept: BTreeMap<String, Retained> = carried
        .iter()
        .map(|item| (item.key.clone(), item.clone()))
        .collect();
    for entry in entries {
        for (key, after) in grant_changes(entry) {
            match after {
                None => {
                    kept.remove(&key);
                }
                Some(after) => {
                    kept.insert(
                        key.clone(),
                        Retained {
                            seq: entry.envelope.seq,
                            envelope_hash: entry.envelope.hash()?,
                            key,
                            after,
                        },
                    );
                }
            }
        }
    }
    Ok(kept)
}
