//! Three doctor rows about how keys join an owner on this node.
//!
//! - `key_links_retired`: key links no longer join a key to an owner. A node
//!   that still holds link files under `.ryeos/node/trust/links/` refuses to
//!   start; this row lists the same files offline, each with the key it
//!   joined, the principal and the expiry, and gives the cure. The read is
//!   for display only and grants nothing.
//! - `principal_keys_without_grant`: a key a pinned principal record names as
//!   active resolves an owner, but acts on nothing here without its own live
//!   grant. The row names each such key so the operator can grant it or
//!   retire it from the record. It is information only: it grants, refuses
//!   and changes nothing, and it appears only in the operator's own doctor
//!   output. A key that is the node's operator (the configured operator key or
//!   an active Operator-role signer) is never listed, because its standing
//!   does not come from a grant.
//! - `principal_keys_retired_holdings`: a key a pinned principal record
//!   retired stands only for the content the node held signed by it when the
//!   retiring record was pinned (its holdings record) and what the record
//!   vouches. The row lists each retired key with whether its holdings record
//!   is present and verifies; a key without one stands only where its record
//!   vouches. Information only: it changes nothing.

use std::collections::BTreeSet;
use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, FAIL, OK, WARN};
use ryeos_engine::trust::PrincipalKeyState;
use serde_json::{Value, json};

const RETIRED_ROW: &str = "key_links_retired";
const UNGRANTED_ROW: &str = "principal_keys_without_grant";
const RETIRED_HOLDINGS_ROW: &str = "principal_keys_retired_holdings";

/// Most keys the `principal_keys_without_grant` row names; the total is
/// always given.
pub(crate) const MAX_UNGRANTED_LISTED: usize = 50;

fn row(name: &str, status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: name.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The `key_links_retired` row for the node at `app_root`.
pub(crate) fn key_links_retired(app_root: &Path) -> CheckResult {
    match ryeos_engine::trust::retired_key_links(app_root) {
        Ok(found) if found.is_empty() => row(RETIRED_ROW, OK, json!({ "files": 0 })),
        Ok(found) => row(
            RETIRED_ROW,
            FAIL,
            json!({
                "code": ryeos_engine::trust::KEY_LINKS_RETIRED,
                "files": found.iter().map(|link| link.describe()).collect::<Vec<_>>(),
                "fix": ryeos_engine::trust::key_links_retired_message(app_root, &found),
            }),
        ),
        Err(error) => row(RETIRED_ROW, FAIL, json!({ "error": error.to_string() })),
    }
}

/// One pinned record as the row reads it: its principal, its tagged head and
/// each key it names with that key's state.
pub(crate) struct PinnedKeys {
    pub principal: String,
    pub head: String,
    pub keys: Vec<(String, PrincipalKeyState)>,
}

/// One key the row names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UngrantedKey {
    pub fingerprint: String,
    pub principal: String,
    pub head: String,
}

/// Every key a pinned record names as active that is not the operator and
/// has no live grant, sorted, with at most [`MAX_UNGRANTED_LISTED`] returned
/// beside the total. Retired and revoked keys are never listed.
pub(crate) fn ungranted_keys(
    pins: &[PinnedKeys],
    is_operator: impl Fn(&str) -> bool,
    live_grants: &BTreeSet<String>,
) -> (Vec<UngrantedKey>, usize) {
    let mut found: Vec<UngrantedKey> = pins
        .iter()
        .flat_map(|pin| {
            pin.keys
                .iter()
                .filter(|(_, state)| *state == PrincipalKeyState::Active)
                .map(move |(fingerprint, _)| UngrantedKey {
                    fingerprint: fingerprint.clone(),
                    principal: pin.principal.clone(),
                    head: pin.head.clone(),
                })
        })
        .filter(|key| {
            let bare = key
                .fingerprint
                .strip_prefix("fp:")
                .unwrap_or(&key.fingerprint);
            !is_operator(&key.fingerprint) && !live_grants.contains(bare)
        })
        .collect();
    found.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    found.dedup();
    let total = found.len();
    found.truncate(MAX_UNGRANTED_LISTED);
    (found, total)
}

/// The row from what [`ungranted_keys`] found.
pub(crate) fn ungranted_row(found: &[UngrantedKey], total: usize) -> CheckResult {
    if total == 0 {
        return row(UNGRANTED_ROW, OK, json!({ "keys": 0 }));
    }
    row(
        UNGRANTED_ROW,
        WARN,
        json!({
            "total": total,
            "listed": found.iter().map(|key| json!({
                "fingerprint": key.fingerprint,
                "principal": key.principal,
                "record_head": key.head,
            })).collect::<Vec<_>>(),
            "note": "each key is active in a pinned principal record, so it resolves an owner, \
                     but it holds no live grant on this node and acts on nothing here",
            "fix": "if the key should act on this node: `ryeos authorize-client --public-key \
                    <key> --scopes <scope,...>`; if it is no longer used: retire it on the \
                    principal record and pin the record again with `ryeos trust principal pin`",
        }),
    )
}

/// The `principal_keys_without_grant` row for the node at `app_root`.
pub(crate) fn principal_keys_without_grant(app_root: &Path) -> CheckResult {
    let gather = || -> anyhow::Result<CheckResult> {
        let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
        let node = ryeos_node_runtime::identity::NodeIdentity::load(&root.node_signing_key_path())?;
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
            .map_err(|error| anyhow::anyhow!("load the node signer registry: {error}"))?;
        let pins: Vec<PinnedKeys> = trust
            .succession()
            .map(|graph| graph.principal_records().to_vec())
            .unwrap_or_default()
            .iter()
            .map(|entry| PinnedKeys {
                principal: entry.principal.to_string(),
                head: entry.record.head_digest().to_owned(),
                keys: entry
                    .record
                    .keys()
                    .map(|(fingerprint, state)| (fingerprint.to_owned(), state))
                    .collect(),
            })
            .collect();
        let now = lillux::time::unix_secs_now();
        let live_grants: BTreeSet<String> = ryeos_node_runtime::identity::inspect_authorized_keys(
            &root.authorized_keys_dir(),
            &node,
        )?
        .into_iter()
        .filter_map(|inspection| match inspection.state {
            ryeos_node_runtime::identity::GrantFileState::Current(grant)
                if grant.ensure_unexpired(now).is_ok() =>
            {
                Some(grant.fingerprint.clone())
            }
            _ => None,
        })
        .collect();
        let (found, total) = ungranted_keys(
            &pins,
            |key| ryeos_app::operator_authority::is_operator_key(app_root, &trust, key),
            &live_grants,
        );
        Ok(ungranted_row(&found, total))
    };
    gather().unwrap_or_else(|error| {
        row(
            UNGRANTED_ROW,
            WARN,
            json!({ "error": format!("{error:#}") }),
        )
    })
}

/// One key a pinned record retired, with the state of its holdings record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetiredKeyHoldings {
    pub fingerprint: String,
    pub principal: String,
    pub state: ryeos_engine::trust::PrincipalKeyHoldingsState,
}

/// Every key a pinned record names as retired, sorted, each with the state
/// `state_of` (given the bare fingerprint) reports for its holdings record.
pub(crate) fn retired_key_holdings(
    pins: &[PinnedKeys],
    state_of: impl Fn(&str) -> ryeos_engine::trust::PrincipalKeyHoldingsState,
) -> Vec<RetiredKeyHoldings> {
    let mut found: Vec<RetiredKeyHoldings> = pins
        .iter()
        .flat_map(|pin| {
            pin.keys
                .iter()
                .filter(|(_, state)| *state == PrincipalKeyState::Retired)
                .map(move |(fingerprint, _)| (fingerprint.clone(), pin.principal.clone()))
        })
        .map(|(fingerprint, principal)| {
            let bare = fingerprint
                .strip_prefix("fp:")
                .unwrap_or(&fingerprint)
                .to_owned();
            RetiredKeyHoldings {
                state: state_of(&bare),
                fingerprint,
                principal,
            }
        })
        .collect();
    found.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    found.dedup();
    found
}

/// The row from what [`retired_key_holdings`] found: OK when every retired
/// key has a holdings record that verifies, WARN otherwise.
pub(crate) fn retired_holdings_row(found: &[RetiredKeyHoldings]) -> CheckResult {
    use ryeos_engine::trust::PrincipalKeyHoldingsState;
    let keys: Vec<Value> = found
        .iter()
        .map(|key| {
            let mut entry = json!({
                "fingerprint": key.fingerprint,
                "principal": key.principal,
            });
            match &key.state {
                PrincipalKeyHoldingsState::Held { digests } => {
                    entry["holdings"] = json!("present");
                    entry["digests"] = json!(digests);
                }
                PrincipalKeyHoldingsState::Missing => entry["holdings"] = json!("missing"),
                PrincipalKeyHoldingsState::Damaged { code, reason } => {
                    entry["holdings"] = json!("damaged");
                    entry["code"] = json!(code);
                    entry["error"] = json!(reason);
                }
            }
            entry
        })
        .collect();
    let all_held = found
        .iter()
        .all(|key| matches!(key.state, PrincipalKeyHoldingsState::Held { .. }));
    if all_held {
        return row(
            RETIRED_HOLDINGS_ROW,
            OK,
            json!({
                "keys": keys,
                "note": "a retired principal key stands only for what this node held signed by \
                         it when the retiring record was pinned, and what its record vouches",
            }),
        );
    }
    row(
        RETIRED_HOLDINGS_ROW,
        WARN,
        json!({
            "keys": keys,
            "code": "principal_key_retired_unheld",
            "note": "a retired key with no holdings record that verifies stands only for \
                     statements its record vouches; everything else it signed is refused \
                     principal_key_retired_unheld",
            "fix": "with the node stopped, apply the principal record that retires the key \
                    again with `ryeos trust principal pin` so this node records what it holds \
                    signed by the key (move a damaged holdings file aside first), or vouch the \
                    exact digests that should stand with a `vouch` event in the record and pin \
                    it",
        }),
    )
}

/// The `principal_keys_retired_holdings` row for the node at `app_root`.
pub(crate) fn principal_keys_retired_holdings(app_root: &Path) -> CheckResult {
    let gather = || -> anyhow::Result<CheckResult> {
        let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
            .map_err(|error| anyhow::anyhow!("load the node key: {error}"))?;
        let pins: Vec<PinnedKeys> = ryeos_engine::trust::load_principal_pins(app_root, &node_key)
            .map_err(|error| anyhow::anyhow!("load the principal pins: {error}"))?
            .iter()
            .map(|entry| PinnedKeys {
                principal: entry.principal.to_string(),
                head: entry.record.head_digest().to_owned(),
                keys: entry
                    .record
                    .keys()
                    .map(|(fingerprint, state)| (fingerprint.to_owned(), state))
                    .collect(),
            })
            .collect();
        let found = retired_key_holdings(&pins, |bare| {
            ryeos_engine::trust::principal_key_holdings_state(app_root, &node_key, bare)
        });
        Ok(retired_holdings_row(&found))
    };
    gather().unwrap_or_else(|error| {
        row(
            RETIRED_HOLDINGS_ROW,
            WARN,
            json!({ "error": format!("{error:#}") }),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(byte: u8) -> String {
        format!("fp:{}", format!("{byte:02x}").repeat(32))
    }

    fn bare(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn pin(keys: &[(u8, PrincipalKeyState)]) -> PinnedKeys {
        PinnedKeys {
            principal: "pid:v1:aa".to_owned(),
            head: "sha256:bb".to_owned(),
            keys: keys
                .iter()
                .map(|(byte, state)| (fp(*byte), *state))
                .collect(),
        }
    }

    fn listed(pins: &[PinnedKeys], operator: &[u8], granted: &[u8]) -> (Vec<String>, usize) {
        let operators: Vec<String> = operator.iter().map(|byte| fp(*byte)).collect();
        let grants: BTreeSet<String> = granted.iter().map(|byte| bare(*byte)).collect();
        let (found, total) =
            ungranted_keys(pins, |key| operators.iter().any(|o| o == key), &grants);
        (
            found.into_iter().map(|key| key.fingerprint).collect(),
            total,
        )
    }

    #[test]
    fn a_record_key_with_no_live_grant_is_listed_and_one_with_a_grant_is_not() {
        let pins = [pin(&[(2, PrincipalKeyState::Active)])];
        assert_eq!(listed(&pins, &[], &[]), (vec![fp(2)], 1));
        // A live grant (an expired one is left out of `granted` by the caller).
        assert_eq!(listed(&pins, &[], &[2]), (vec![], 0));
    }

    #[test]
    fn retired_and_revoked_record_keys_are_not_listed() {
        let pins = [pin(&[
            (2, PrincipalKeyState::Retired),
            (3, PrincipalKeyState::Revoked),
        ])];
        assert_eq!(listed(&pins, &[], &[]), (vec![], 0));
    }

    #[test]
    fn a_key_that_is_the_operator_is_never_listed() {
        // The configured operator key and an active Operator-role signer both
        // pass the operator judgement, grant or no grant.
        let pins = [pin(&[
            (1, PrincipalKeyState::Active),
            (4, PrincipalKeyState::Active),
        ])];
        assert_eq!(listed(&pins, &[1, 4], &[]), (vec![], 0));
    }

    #[test]
    fn the_row_names_at_most_the_bound_and_always_the_total() {
        let keys: Vec<(u8, PrincipalKeyState)> = (0..=MAX_UNGRANTED_LISTED as u8)
            .map(|byte| (byte, PrincipalKeyState::Active))
            .collect();
        let pins = [pin(&keys)];
        let (found, total) = listed(&pins, &[], &[]);
        assert_eq!(found.len(), MAX_UNGRANTED_LISTED);
        assert_eq!(total, MAX_UNGRANTED_LISTED + 1);
        let shown = ungranted_row(&ungranted_keys(&pins, |_| false, &BTreeSet::new()).0, total);
        assert_eq!(shown.status, WARN);
        assert_eq!(shown.detail["total"], MAX_UNGRANTED_LISTED + 1);
        assert_eq!(
            shown.detail["listed"].as_array().unwrap().len(),
            MAX_UNGRANTED_LISTED
        );
        assert_eq!(shown.detail["listed"][0]["record_head"], "sha256:bb");
        let fix = shown.detail["fix"].as_str().unwrap();
        assert!(fix.contains("if the key should act on this node"), "{fix}");
        assert!(fix.contains("if it is no longer used"), "{fix}");
    }

    #[test]
    fn a_node_with_no_link_files_passes_and_one_with_a_link_file_fails_listing_it() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(key_links_retired(root.path()).status, OK);
        let dir = ryeos_engine::trust::retired_key_links_dir(root.path());
        std::fs::create_dir_all(dir.join("revoked")).unwrap();
        assert_eq!(key_links_retired(root.path()).status, OK);
        std::fs::write(
            dir.join("revoked/bb.json"),
            "{\"link_id\":\"bb\",\"revoked_at\":\"t\"}",
        )
        .unwrap();
        let shown = key_links_retired(root.path());
        assert_eq!(shown.status, FAIL);
        assert_eq!(shown.detail["code"], "key_links_retired");
        assert!(
            shown.detail["files"][0]
                .as_str()
                .unwrap()
                .contains("link bb")
        );
    }
    #[test]
    fn retired_keys_are_listed_with_their_holdings_state() {
        use ryeos_engine::trust::PrincipalKeyHoldingsState;
        let pins = [pin(&[
            (2, PrincipalKeyState::Active),
            (3, PrincipalKeyState::Retired),
            (4, PrincipalKeyState::Retired),
            (5, PrincipalKeyState::Revoked),
        ])];
        let state_of = |key: &str| {
            if key == bare(3) {
                PrincipalKeyHoldingsState::Held { digests: 7 }
            } else {
                PrincipalKeyHoldingsState::Missing
            }
        };
        let found = retired_key_holdings(&pins, state_of);
        assert_eq!(
            found
                .iter()
                .map(|key| key.fingerprint.clone())
                .collect::<Vec<_>>(),
            vec![fp(3), fp(4)]
        );
        let shown = retired_holdings_row(&found);
        assert_eq!(shown.status, WARN);
        assert_eq!(shown.detail["code"], "principal_key_retired_unheld");
        assert_eq!(shown.detail["keys"][0]["holdings"], "present");
        assert_eq!(shown.detail["keys"][0]["digests"], 7);
        assert_eq!(shown.detail["keys"][1]["holdings"], "missing");
        let fix = shown.detail["fix"].as_str().unwrap();
        assert!(fix.contains("ryeos trust principal pin"), "{fix}");
    }

    #[test]
    fn the_retired_holdings_row_passes_when_every_retired_key_has_holdings() {
        use ryeos_engine::trust::PrincipalKeyHoldingsState;
        let pins = [pin(&[(3, PrincipalKeyState::Retired)])];
        let found = retired_key_holdings(&pins, |_| PrincipalKeyHoldingsState::Held { digests: 0 });
        assert_eq!(retired_holdings_row(&found).status, OK);
        assert_eq!(retired_holdings_row(&[]).status, OK);
        let damaged = retired_key_holdings(&pins, |_| PrincipalKeyHoldingsState::Damaged {
            code: "trust_record_wrong_signer",
            reason: "signed by another key".to_owned(),
        });
        let shown = retired_holdings_row(&damaged);
        assert_eq!(shown.status, WARN);
        assert_eq!(shown.detail["keys"][0]["holdings"], "damaged");
        assert_eq!(shown.detail["keys"][0]["code"], "trust_record_wrong_signer");
    }
}
