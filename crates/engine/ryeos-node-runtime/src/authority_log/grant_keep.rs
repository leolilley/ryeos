//! Which entries retention must not lose: the newest entry of every grant
//! that is still in force. A grant is named by its key, not by the identity
//! that holds it, so a second key or a role change on the same identity keeps
//! the first key's entry. A grant whose newest entry ends it keeps nothing.

use std::collections::BTreeMap;

use anyhow::Result;

use super::{Entry, Retained};
use crate::act_applier::{GENESIS_GRANT_KIND, GRANT_ISSUE_KIND, GRANT_WITHDRAW_KIND};

/// The grant key an entry's act names, when the entry issues or ends a grant.
fn grant_key(entry: &Entry) -> Option<&str> {
    let grant_kind = matches!(
        entry.envelope.kind.as_str(),
        GENESIS_GRANT_KIND | GRANT_ISSUE_KIND | GRANT_WITHDRAW_KIND
    );
    if !grant_kind {
        return None;
    }
    entry.body.as_ref()?.act.get("key")?.as_str()
}

/// The newest entry of each grant in force: the `carried` ones from the last
/// checkpoint first, then `entries` oldest to newest, a newer entry replacing
/// an older one and a withdrawal removing it.
pub(super) fn grants_in_force(
    carried: &[Retained],
    entries: &[Entry],
) -> Result<BTreeMap<String, Retained>> {
    let mut kept: BTreeMap<String, Retained> = carried
        .iter()
        .map(|item| (item.key.clone(), item.clone()))
        .collect();
    for entry in entries {
        let Some(key) = grant_key(entry) else {
            continue;
        };
        let after = entry.body.as_ref().and_then(|body| body.after.clone());
        match (entry.envelope.kind.as_str(), after) {
            (GRANT_WITHDRAW_KIND, _) | (_, None) => {
                kept.remove(key);
            }
            (_, Some(after)) => {
                kept.insert(
                    key.to_owned(),
                    Retained {
                        seq: entry.envelope.seq,
                        envelope_hash: entry.envelope.hash()?,
                        key: key.to_owned(),
                        after,
                    },
                );
            }
        }
    }
    Ok(kept)
}
