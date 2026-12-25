//! Which entries retention must not lose: the newest entry of every grant
//! that is still in force. A grant is named by its key, not by the identity
//! that holds it, so a second key or a role change on the same identity keeps
//! the first key's entry. A grant whose newest entry ends it keeps nothing.

use std::collections::BTreeMap;

use anyhow::Result;

use super::{Entry, Retained};
use crate::act_applier::{
    GENESIS_GRANT_KIND, GRANT_ISSUE_KIND, GRANT_WITHDRAW_KIND, ROTATE_KIND, TOP_UP_KIND,
};

/// What an entry does to the grants in force: the keys whose grant it ends,
/// then the key whose grant it issues (the entry's `after` is that grant's
/// digest). A top-up replaces its key's grant; a rotation ends the retired
/// key's and issues the new key's.
fn grant_effects(entry: &Entry) -> (Vec<&str>, Option<&str>) {
    let Some(body) = entry.body.as_ref() else {
        return (Vec::new(), None);
    };
    let named = |field: &str| body.act.get(field).and_then(|value| value.as_str());
    match entry.envelope.kind.as_str() {
        GENESIS_GRANT_KIND | GRANT_ISSUE_KIND | TOP_UP_KIND => (Vec::new(), named("key")),
        GRANT_WITHDRAW_KIND => (named("key").into_iter().collect(), None),
        ROTATE_KIND => (named("retired").into_iter().collect(), named("issued")),
        _ => (Vec::new(), None),
    }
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
        let (ended, issued) = grant_effects(entry);
        for key in ended {
            kept.remove(key);
        }
        let Some(key) = issued else {
            continue;
        };
        match entry.body.as_ref().and_then(|body| body.after.clone()) {
            None => {
                kept.remove(key);
            }
            Some(after) => {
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
