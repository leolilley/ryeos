//! A doctor row for grants a revoke left live.
//!
//! A revoke withdraws a key's grant first and then its dependents (the
//! grants it passed on and the enrolments it bounded), one act each. A node
//! that stopped between those acts has withdrawn the key and left some of its
//! dependents live. The row lists each live grant whose granter or bounding
//! key holds a tombstone, and says to run the revoke again, which converges.
//! It reads and changes nothing.

use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, OK, WARN};
use serde_json::{Value, json};

const ROW: &str = "revoked_key_dependents_live";

/// Most grants the row names; the total is always given.
pub(crate) const MAX_LISTED: usize = 50;

/// One live grant whose granter or bounding key was revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeftLive {
    pub fingerprint: String,
    pub revoked_key: String,
}

/// Every live grant in `grants` that `was_granted` or was enrolled under a
/// key in `revoked`, sorted, with at most [`MAX_LISTED`] returned beside the
/// total.
pub(crate) fn left_live<G>(
    grants: &[G],
    revoked: &[String],
    fingerprint: impl Fn(&G) -> &str,
    depends_on: impl Fn(&G, &str) -> bool,
) -> (Vec<LeftLive>, usize) {
    let mut found: Vec<LeftLive> = grants
        .iter()
        .flat_map(|grant| {
            revoked
                .iter()
                .filter(|key| depends_on(grant, key.as_str()) && fingerprint(grant) != key.as_str())
                .map(|key| LeftLive {
                    fingerprint: fingerprint(grant).to_owned(),
                    revoked_key: key.clone(),
                })
        })
        .collect();
    found.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    found.dedup();
    let total = found.len();
    found.truncate(MAX_LISTED);
    (found, total)
}

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The row for a result of [`left_live`].
pub(crate) fn row_for(found: &[LeftLive], total: usize) -> CheckResult {
    if total == 0 {
        return row(OK, json!({ "grants": 0 }));
    }
    row(
        WARN,
        json!({
            "grants": total,
            "listed": found.iter().map(|grant| json!({
                "fingerprint": grant.fingerprint,
                "revoked_key": grant.revoked_key,
            })).collect::<Vec<_>>(),
            "note": "each grant is live although the key that passed it on, or bounded its enrolment, was revoked: an earlier revoke stopped before it reached it",
            "fix": "run `ryeos identity revoke-key --fingerprint <revoked_key> --reason <reason>` again for each revoked_key; it withdraws what is left",
        }),
    )
}

/// The `revoked_key_dependents_live` row for the node at `app_root`.
pub(crate) fn revoked_key_dependents_live(app_root: &Path) -> CheckResult {
    let gather = || -> anyhow::Result<CheckResult> {
        let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
        let node = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
        let auth_dir = root.authorized_keys_dir();
        let revoked: Vec<String> = ryeos_node_runtime::grant_revocation::inspect_tombstones(
            &ryeos_node_runtime::grant_revocation::revocations_dir(&auth_dir),
            &node,
        )?
        .into_iter()
        .filter_map(|entry| match entry.state {
            ryeos_node_runtime::grant_revocation::TombstoneState::Sound(tombstone) => {
                Some(tombstone.fingerprint)
            }
            _ => None,
        })
        .collect();
        let now = lillux::time::unix_secs_now();
        let live: Vec<_> = ryeos_node_runtime::identity::inspect_authorized_keys(&auth_dir, &node)?
            .into_iter()
            .filter_map(|inspection| match inspection.state {
                ryeos_node_runtime::identity::GrantFileState::Current(grant)
                    if grant.ensure_unexpired(now).is_ok() =>
                {
                    Some(grant)
                }
                _ => None,
            })
            .collect();
        let (found, total) = left_live(
            &live,
            &revoked,
            |grant| grant.fingerprint.as_str(),
            |grant, key| grant.was_granted_by(key) || grant.was_enrolled_under(key),
        );
        Ok(row_for(&found, total))
    };
    gather().unwrap_or_else(|error| row(WARN, json!({ "error": format!("{error:#}") })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grant as the test names it: its key and the key it depends on.
    struct Grant(&'static str, &'static str);

    fn found(grants: &[Grant], revoked: &[&str]) -> (Vec<LeftLive>, usize) {
        let revoked: Vec<String> = revoked.iter().map(|key| (*key).to_owned()).collect();
        left_live(
            grants,
            &revoked,
            |grant| grant.0,
            |grant, key| grant.1 == key,
        )
    }

    #[test]
    fn a_live_grant_under_a_revoked_key_is_listed_and_the_rest_are_not() {
        let grants = [Grant("a", ""), Grant("b", "k"), Grant("c", "other")];
        let (listed, total) = found(&grants, &["k"]);
        assert_eq!(total, 1);
        assert_eq!(
            listed,
            vec![LeftLive {
                fingerprint: "b".to_owned(),
                revoked_key: "k".to_owned()
            }]
        );
        assert_eq!(row_for(&listed, total).status, WARN);
        let (none, total) = found(&grants, &[]);
        assert!(none.is_empty());
        assert_eq!(row_for(&none, total).status, OK);
    }

    #[test]
    fn the_list_is_bounded_and_the_total_is_not() {
        let names: Vec<&'static str> = (0..70)
            .map(|n| &*Box::leak(format!("g{n:03}").into_boxed_str()))
            .collect();
        let grants: Vec<Grant> = names.iter().map(|name| Grant(name, "k")).collect();
        let (listed, total) = found(&grants, &["k"]);
        assert_eq!((listed.len(), total), (MAX_LISTED, 70));
    }
}
