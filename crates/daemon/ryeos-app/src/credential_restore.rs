//! Planning a credential restore: the files a restore leaves in place, merged
//! from a verified backup, the target node's own credential set and any
//! revocation exports.
//!
//! A restore adds and revokes; it never un-issues and never rolls a ledger
//! back:
//!
//! - Directories that only ever grow (grant tombstones, delegation
//!   revocations, spent grant uses, principal unpin tombstones, key-link
//!   revocations) are the union of every source; a file the target already
//!   holds is kept as it is.
//! - The signer registry and the offline-operation ledger are chains. The
//!   longest chain among the sources wins, every other must be a prefix of
//!   it, and two chains that differ at one position refuse the restore
//!   (`restore_signer_chain_fork`, `restore_ledger_fork`).
//! - Grants and delegations the target holds are kept. A backed-up grant is
//!   added only when the target has none for that key and no tombstone from
//!   any source names its digest; a backed-up delegation only when no source
//!   revoked it.
//! - A backed-up principal pin whose id a tombstone names is not written.
//! - The vault reverts to the backup's when the backup carries a vault key:
//!   its key and its store come from the backup together. Every other key the target holds is kept; one the
//!   target lacks comes from the backup; one the backup recorded as absent
//!   stays absent.
//!
//! The plan lists files in write order: the two ledgers first, then every
//! revocation, the signer registry, the keys and vault, pins and other trust
//! records, and grants last, so an interruption never leaves a grant on disk
//! whose revocation is not.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use lillux::crypto::VerifyingKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::credential_backup::ParsedBackup;

const OFFLINE_LEDGER: &str = "state/offline-operations/ledger";
const GRANT_USES: &str = "node/auth/grant-uses";
const REVOCATIONS: &[&str] = &[
    "node/auth/revoked",
    "node/auth/delegation_revocations",
    "node/trust/principals/revoked",
    "node/trust/links/revoked",
];
const SIGNER_RECORDS: &str = "node/trust/signers";
const SIGNER_EVENTS: &str = "node/trust/events";
const GRANTS: &str = "node/auth/authorized_keys";
const GRANT_TOMBSTONES: &str = "node/auth/revoked";
const DELEGATIONS: &str = "node/auth/delegations";
const DELEGATION_REVOCATIONS: &str = "node/auth/delegation_revocations";
const PRINCIPAL_PINS: &str = "node/trust/principals";
const PRINCIPAL_PIN_TOMBSTONES: &str = "node/trust/principals/revoked";
const TRUST: &str = "node/trust";
const VAULT_HOME: &str = "node/vault";
const VAULT_STORE: &str = "state/secrets/store.enc";
const VAULT_KEY: &str = "node/vault/private_key.pem";
const KEY_HOMES: &[&str] = &[
    "node/identity",
    "node/vault",
    "node/operator",
    "node/authoring",
];
const LEDGER_CHECKPOINT: &str = "checkpoint.json";

/// Where a restore's files come from.
pub struct RestoreSources<'a> {
    /// The backup, already verified against the pinned node.
    pub backup: &'a ParsedBackup,
    /// The backup's sealed files, opened with the recovery key, by path.
    pub opened: &'a BTreeMap<String, Zeroizing<Vec<u8>>>,
    /// Revocation exports, each already verified against the pinned node.
    pub exports: &'a [ParsedBackup],
    /// The target node's own credential set, by path below its state dir.
    pub target: &'a BTreeMap<String, Vec<u8>>,
    /// The node key every source is signed under.
    pub node_key: &'a VerifyingKey,
}

/// What a restore writes, in order, and what it chose.
#[derive(Default)]
pub struct RestorePlan {
    /// Every file the restore leaves in place, in write order.
    pub files: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub summary: RestorePlanSummary,
}

/// The choices of a plan, for the receipt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestorePlanSummary {
    /// Grant files added from the backup.
    pub restored_grants: Vec<String>,
    /// Backed-up grant files not written because a tombstone names them.
    pub tombstoned_grants: Vec<String>,
    /// Backed-up grant files not written because the target holds one.
    pub kept_target_grants: Vec<String>,
    /// Backed-up delegations not written because a source revoked them.
    pub revoked_delegations: Vec<String>,
    /// Backed-up principal pins not written because a tombstone names them.
    pub withdrawn_pins: Vec<String>,
    /// Which source's signer chain was kept, and its length.
    pub signer_chain: ChainChoice,
    /// Which source's offline-operation ledger was kept, and its length.
    pub offline_ledger: ChainChoice,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainChoice {
    pub source: String,
    pub entries: usize,
}

type Files<'a> = BTreeMap<&'a str, &'a [u8]>;

fn under<'a>(files: &'a BTreeMap<String, Vec<u8>>, prefix: &str) -> Files<'a> {
    files
        .iter()
        .filter(|(path, _)| in_tree(path, prefix))
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect()
}

fn in_tree(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// One named source of files.
struct Source<'a> {
    name: String,
    files: &'a BTreeMap<String, Vec<u8>>,
}

/// Plan the restore of `sources`.
pub fn plan_restore(sources: &RestoreSources<'_>) -> Result<RestorePlan> {
    // Sealed files reopened into the backup's plain view, so one map holds
    // every file the backup carries.
    let mut backup_files = sources.backup.files.clone();
    for (path, plaintext) in sources.opened {
        backup_files.insert(path.clone(), plaintext.to_vec());
    }
    let mut ordered = Vec::new();
    for (index, export) in sources.exports.iter().enumerate() {
        ordered.push(Source {
            name: format!("export {}", index + 1),
            files: &export.files,
        });
    }
    // Priority for a file several sources hold: the target first (what is
    // live), then each export, then the backup.
    let mut by_priority = vec![Source {
        name: "target".to_owned(),
        files: sources.target,
    }];
    by_priority.extend(ordered);
    by_priority.push(Source {
        name: "backup".to_owned(),
        files: &backup_files,
    });

    let mut plan = RestorePlan::default();
    let mut written: BTreeSet<String> = BTreeSet::new();

    // 1. The offline-operation ledger: target and backup only.
    let ledger_sources: Vec<&Source> = by_priority
        .iter()
        .filter(|source| source.name == "target" || source.name == "backup")
        .collect();
    let (ledger_source, ledger_files) = longest_chain(
        &ledger_sources,
        OFFLINE_LEDGER,
        ledger_entry_sequence,
        "restore_ledger_fork",
    )?;
    plan.summary.offline_ledger = ChainChoice {
        source: ledger_source,
        entries: ledger_files
            .keys()
            .filter(|path| ledger_entry_sequence(path).is_some())
            .count(),
    };
    for (path, bytes) in &ledger_files {
        put(&mut plan, &mut written, path, bytes);
    }

    // 2. Spent grant uses and every revocation: the union.
    for tree in std::iter::once(&GRANT_USES).chain(REVOCATIONS) {
        for source in &by_priority {
            for (path, bytes) in under(source.files, tree) {
                put(&mut plan, &mut written, path, bytes);
            }
        }
    }
    let tombstoned_grant_digests: BTreeSet<String> = written
        .iter()
        .filter(|path| in_tree(path, GRANT_TOMBSTONES))
        .filter_map(|path| file_name(path).strip_suffix(".toml").map(str::to_owned))
        .collect();
    let revoked_delegations: BTreeSet<String> = written
        .iter()
        .filter(|path| in_tree(path, DELEGATION_REVOCATIONS))
        .map(|path| file_name(path).to_owned())
        .collect();
    let withdrawn_pin_ids: BTreeSet<String> = written
        .iter()
        .filter(|path| in_tree(path, PRINCIPAL_PIN_TOMBSTONES))
        .filter_map(|path| file_name(path).strip_suffix(".json").map(str::to_owned))
        .collect();

    // 3. The signer registry: the longest event chain and its records.
    let (signer_source, event_files) = longest_chain(
        &by_priority.iter().collect::<Vec<_>>(),
        SIGNER_EVENTS,
        event_sequence,
        "restore_signer_chain_fork",
    )?;
    plan.summary.signer_chain = ChainChoice {
        source: signer_source.clone(),
        entries: event_files.len(),
    };
    for (path, bytes) in &event_files {
        put(&mut plan, &mut written, path, bytes);
    }
    if let Some(source) = by_priority
        .iter()
        .find(|source| source.name == signer_source)
    {
        for (path, bytes) in under(source.files, SIGNER_RECORDS) {
            put(&mut plan, &mut written, path, bytes);
        }
    }

    // 4. Keys and the vault. The vault's key and store come from one source
    // together: the backup's when it carries a vault key, else the target's.
    // Every other key the target holds is kept.
    let vault_source = if backup_files.contains_key(VAULT_KEY) {
        &backup_files
    } else {
        sources.target
    };
    for (path, bytes) in vault_source {
        if in_tree(path, VAULT_HOME) || path == VAULT_STORE {
            put(&mut plan, &mut written, path, bytes);
        }
    }
    for home in KEY_HOMES {
        for source in [&by_priority[0], by_priority.last().expect("the backup")] {
            for (path, bytes) in under(source.files, home) {
                if !in_tree(path, VAULT_HOME) {
                    put(&mut plan, &mut written, path, bytes);
                }
            }
        }
    }

    // 5. Principal pins and records, key links and every other trust file:
    // the union, the target's first, without a pin a tombstone withdrew.
    for source in &by_priority {
        for (path, bytes) in under(source.files, TRUST) {
            if in_tree(path, SIGNER_EVENTS) || in_tree(path, SIGNER_RECORDS) {
                continue;
            }
            if in_tree(path, PRINCIPAL_PINS)
                && path.ends_with(".pin.json")
                && let Some(id) = pin_id(path, bytes, sources.node_key)
                && withdrawn_pin_ids.contains(&id)
            {
                if !plan.summary.withdrawn_pins.contains(&path.to_owned()) {
                    plan.summary.withdrawn_pins.push(path.to_owned());
                }
                continue;
            }
            put(&mut plan, &mut written, path, bytes);
        }
    }

    // 6. Grants and delegations, last.
    for (path, bytes) in under(sources.target, GRANTS) {
        put(&mut plan, &mut written, path, bytes);
    }
    for (path, bytes) in under(&backup_files, GRANTS) {
        if sources.target.contains_key(path) {
            plan.summary.kept_target_grants.push(path.to_owned());
        } else if tombstoned_grant_digests.contains(&lillux::sha256_hex(bytes)) {
            plan.summary.tombstoned_grants.push(path.to_owned());
        } else {
            plan.summary.restored_grants.push(path.to_owned());
            put(&mut plan, &mut written, path, bytes);
        }
    }
    for (path, bytes) in under(sources.target, DELEGATIONS) {
        put(&mut plan, &mut written, path, bytes);
    }
    for (path, bytes) in under(&backup_files, DELEGATIONS) {
        if sources.target.contains_key(path) {
            continue;
        }
        if revoked_delegations.contains(file_name(path)) {
            plan.summary.revoked_delegations.push(path.to_owned());
        } else {
            put(&mut plan, &mut written, path, bytes);
        }
    }
    Ok(plan)
}

fn put(plan: &mut RestorePlan, written: &mut BTreeSet<String>, path: &str, bytes: &[u8]) {
    if written.insert(path.to_owned()) {
        plan.files
            .push((path.to_owned(), Zeroizing::new(bytes.to_vec())));
    }
}

/// The id of a node-signed principal pin file, or `None` when it does not
/// verify (the caller's verification has already refused such a file).
fn pin_id(path: &str, bytes: &[u8], node_key: &VerifyingKey) -> Option<String> {
    let body =
        ryeos_engine::trust::verify_node_signed_text(std::path::Path::new(path), bytes, node_key)
            .ok()?;
    let pin: ryeos_engine::trust::PrincipalPinBody = serde_json::from_str(&body).ok()?;
    pin.id().ok()
}

fn ledger_entry_sequence(path: &str) -> Option<u64> {
    let stem = file_name(path).strip_suffix(".json")?;
    (stem.len() == 20 && stem.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| stem.parse().ok())
        .flatten()
}

fn event_sequence(path: &str) -> Option<u64> {
    let (sequence, _) = file_name(path).split_once('-')?;
    sequence.parse().ok()
}

/// The longest chain under `tree` among `sources`, with every file of that
/// source under the tree. Every other source's entries must be the winner's
/// entries at the same names with the same bytes, except entries older than
/// the winner's oldest (a winner that rotated them into a checkpoint);
/// anything else is a fork and refuses with `fork_code`.
fn longest_chain(
    sources: &[&Source<'_>],
    tree: &str,
    sequence_of: fn(&str) -> Option<u64>,
    fork_code: &str,
) -> Result<(String, BTreeMap<String, Vec<u8>>)> {
    let chains: Vec<(&str, BTreeMap<&str, &[u8]>)> = sources
        .iter()
        .map(|source| (source.name.as_str(), under(source.files, tree)))
        .collect();
    let entries = |files: &BTreeMap<&str, &[u8]>| {
        files
            .keys()
            .filter_map(|path| sequence_of(path))
            .max()
            .unwrap_or(0)
    };
    let Some((winner_name, winner)) = chains
        .iter()
        .max_by_key(|(_, files)| entries(files))
        .cloned()
    else {
        return Ok((String::new(), BTreeMap::new()));
    };
    let oldest = winner
        .keys()
        .filter_map(|path| sequence_of(path))
        .min()
        .unwrap_or(0);
    for (name, files) in &chains {
        for (path, bytes) in files {
            let Some(sequence) = sequence_of(path) else {
                continue;
            };
            if sequence < oldest {
                continue;
            }
            match winner.get(path) {
                Some(kept) if kept == bytes => {}
                _ => bail!(
                    "{fork_code}: {name}'s {tree} differs from {winner_name}'s at entry {sequence}; the chains have forked and neither is restored"
                ),
            }
        }
    }
    let kept = winner
        .iter()
        .filter(|(path, _)| sequence_of(path).is_some() || file_name(path) == LEDGER_CHECKPOINT)
        .map(|(path, bytes)| ((*path).to_owned(), bytes.to_vec()))
        .collect();
    Ok((winner_name.to_owned(), kept))
}

#[cfg(test)]
#[path = "credential_restore_tests.rs"]
mod tests;
