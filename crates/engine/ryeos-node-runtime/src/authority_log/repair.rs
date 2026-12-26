//! The truncation a signed stopped-node repair makes: the log cut at the
//! position the request names, one repair entry written there, and a head
//! signed over it, all checked against a fresh scan first.
//!
//! The head's role and policy maps are the ones the kept entries leave. The
//! volume holds only the current head, so when that head stands before the
//! break its maps are carried through the kept entries after it; when it
//! covered dropped entries, every file a dropped entry named is set back to
//! what the last kept entry naming it left, or dropped from the map when no
//! kept entry named it, and the start then refuses the file until it is
//! signed again. A dropped line that does not parse could have named any
//! file, so with such a line under the head the maps cannot be derived and
//! the repair is refused.
//!
//! The steps are made crash-safe by a marker written first: it names the
//! digest of the repaired log and carries the head signed over it. A later
//! open that finds the marker finishes the head when the log is the repaired
//! one and discards the marker when it is not.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use lillux::crypto::Ed25519SigningKey;
use serde::{Deserialize, Serialize};

use super::examine::examine;
use super::{Body, Entry, Envelope, HeadBody, SignedHead, authority_log_dir};

/// The marker a repair writes before it changes the log.
const REPAIR_MARKER: &str = "repair.json";

/// The kind of the entry a repair writes at the position it truncates at.
pub const REPAIR_KIND: &str = "authority_log_repair";

/// What a repair request names, each compared with a fresh scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairExpect {
    pub truncate_at: u64,
    pub kept_hash: String,
    pub dropped_digest: String,
}

/// Why a repair changed nothing, each typed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RepairRefusal {
    #[error(
        "authority_log_not_broken: the authority log verifies end to end; there is nothing to repair"
    )]
    NotBroken,
    #[error(
        "authority_log_repair_position_differs: the request truncates at {requested}, and the chain breaks at {found}"
    )]
    PositionDiffers { requested: u64, found: u64 },
    #[error(
        "authority_log_repair_kept_differs: the request keeps through envelope {requested}, and the last kept envelope is {found}"
    )]
    KeptDiffers { requested: String, found: String },
    #[error(
        "authority_log_repair_digest_differs: the request drops bytes with digest {requested}, and the bytes past the break have digest {found}"
    )]
    DigestDiffers { requested: String, found: String },
    #[error("{code}: {detail}")]
    NoRepair { code: &'static str, detail: String },
    #[error(
        "authority_log_repair_signer_not_kept: the signer's grant {key} is not the one the kept log records, so it cannot sign the log's repair"
    )]
    SignerNotKept { key: String },
    #[error(
        "authority_log_repair_maps_unknown: a dropped line under the head does not parse, so the roles and policies the kept entries leave cannot be known"
    )]
    MapsUnknown,
    #[error(transparent)]
    Failed(#[from] std::sync::Arc<anyhow::Error>),
}

impl RepairRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotBroken => "authority_log_not_broken",
            Self::PositionDiffers { .. } => "authority_log_repair_position_differs",
            Self::KeptDiffers { .. } => "authority_log_repair_kept_differs",
            Self::DigestDiffers { .. } => "authority_log_repair_digest_differs",
            Self::NoRepair { code, .. } => code,
            Self::SignerNotKept { .. } => "authority_log_repair_signer_not_kept",
            Self::MapsUnknown => "authority_log_repair_maps_unknown",
            Self::Failed(_) => "authority_log_repair_failed",
        }
    }
}

fn failed(error: anyhow::Error) -> RepairRefusal {
    RepairRefusal::Failed(std::sync::Arc::new(error))
}

/// The marker's body.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    log_digest: String,
    head: SignedHead,
}

/// Truncate the log of the node at `app_root` as `expect` names, writing one
/// repair entry by `actor` whose act is `act` with what the scan found added,
/// when the signer's grant `signer_key` with digest `signer_digest` is one the
/// kept entries record. The caller holds the state lock and the act lock and
/// has judged the signer.
#[allow(clippy::too_many_arguments)]
pub fn repair(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    expect: &RepairExpect,
    actor: crate::grant_body::PrincipalId,
    signer_key: &str,
    signer_digest: &str,
    mut act: serde_json::Value,
    now: u64,
) -> Result<Envelope, RepairRefusal> {
    let dir = authority_log_dir(app_root);
    let scan = super::scan::scan(&dir).map_err(failed)?;
    let examined = examine(app_root, &node_key.public_key()).map_err(failed)?;
    let (Some(broken), Some(report)) = (&scan.broken, &examined.broken) else {
        return Err(RepairRefusal::NotBroken);
    };
    if expect.truncate_at != broken.seq {
        return Err(RepairRefusal::PositionDiffers {
            requested: expect.truncate_at,
            found: broken.seq,
        });
    }
    let kept_hash = report.kept_hash.clone().unwrap_or_default();
    if expect.kept_hash != kept_hash {
        return Err(RepairRefusal::KeptDiffers {
            requested: expect.kept_hash.clone(),
            found: kept_hash,
        });
    }
    if expect.dropped_digest != report.dropped.digest {
        return Err(RepairRefusal::DigestDiffers {
            requested: expect.dropped_digest.clone(),
            found: report.dropped.digest.clone(),
        });
    }
    if let Some(code) = report.no_repair.first() {
        return Err(RepairRefusal::NoRepair {
            code,
            detail: format!(
                "a dropped act is one this repair cannot model ({})",
                report.no_repair.join(", ")
            ),
        });
    }
    let in_force = super::grant_keep::grants_in_force(
        &super::store::newest_checkpoint(&scan.kept)
            .map(|checkpoint| checkpoint.retained)
            .unwrap_or_default(),
        &scan.kept,
    )
    .map_err(failed)?;
    if in_force.get(signer_key).map(|kept| kept.after.as_str()) != Some(signer_digest) {
        return Err(RepairRefusal::SignerNotKept {
            key: signer_key.to_owned(),
        });
    }
    let head = match &scan.head {
        Err(cause) => {
            return Err(failed(anyhow!("read the authority log's head: {cause}")));
        }
        Ok(None) => {
            return Err(RepairRefusal::NoRepair {
                code: "authority_log_head_missing",
                detail: "the log holds no head, so the roles and policies it records cannot be \
                         known"
                    .to_owned(),
            });
        }
        Ok(Some(head)) => head,
    };
    if head.verify(&node_key.public_key()).is_err() {
        return Err(RepairRefusal::NoRepair {
            code: "authority_log_head_unsigned",
            detail: "the stored head is not signed by this node".to_owned(),
        });
    }
    let (node_roles, node_policies) = maps_at_break(&scan, head)?;
    if let serde_json::Value::Object(map) = &mut act {
        map.insert(
            "found".to_owned(),
            serde_json::to_value(report).map_err(|error| failed(error.into()))?,
        );
        let covered = head.body.seq >= broken.seq;
        map.insert(
            "dropped_head_seq".to_owned(),
            if covered {
                serde_json::json!(head.body.seq)
            } else {
                serde_json::Value::Null
            },
        );
    }
    let body = Body {
        actor,
        subject: None,
        act,
        before: None,
        after: None,
    };
    let entry = Entry {
        envelope: Envelope {
            seq: broken.seq,
            prev: kept_hash,
            entry_digest: body.digest().map_err(failed)?,
            time: now,
            kind: REPAIR_KIND.to_owned(),
        },
        body: Some(body),
    };
    let mut bytes = scan.complete[..broken.offset as usize].to_vec();
    bytes.extend(serde_json::to_vec(&entry).map_err(|error| failed(error.into()))?);
    bytes.push(b'\n');
    let envelope = entry.envelope.clone();
    let new_head = SignedHead::sign(
        HeadBody {
            seq: envelope.seq,
            envelope_hash: envelope.hash().map_err(failed)?,
            time: now,
            envelope_window_secs: head.body.envelope_window_secs,
            node_roles: Some(node_roles),
            node_policies: Some(node_policies),
        },
        node_key,
    )
    .map_err(failed)?;
    write_repaired(&dir, &bytes, &new_head).map_err(failed)?;
    Ok(envelope)
}

/// The role and policy maps the kept entries leave, from the verified `head`.
fn maps_at_break(
    scan: &super::scan::Scan,
    head: &SignedHead,
) -> Result<(BTreeMap<String, String>, BTreeMap<String, String>), RepairRefusal> {
    let broken = scan.broken.as_ref().ok_or(RepairRefusal::NotBroken)?;
    let roles = head.body.node_roles.clone().unwrap_or_default();
    let policies = head.body.node_policies.clone().unwrap_or_default();
    if head.body.seq < broken.seq {
        let after = |entry: &&Entry| entry.envelope.seq > head.body.seq;
        return Ok((
            super::node_roles::carry(roles, scan.kept.iter().filter(after)),
            super::node_policies::carry(policies, scan.kept.iter().filter(after)),
        ));
    }
    let mut dropped = Vec::new();
    for line in &scan.dropped {
        match &line.entry {
            Some(entry) if entry.envelope.seq <= head.body.seq => dropped.push(entry.clone()),
            Some(_) => {}
            None if line.offset < head_line_end(scan, head) => {
                return Err(RepairRefusal::MapsUnknown);
            }
            None => {}
        }
    }
    Ok((
        set_back(roles, &dropped, &scan.kept, |map, entries| {
            super::node_roles::carry(map, entries)
        }),
        set_back(policies, &dropped, &scan.kept, |map, entries| {
            super::node_policies::carry(map, entries)
        }),
    ))
}

/// Where the line the head names ends, or the end of the log when the head
/// names no stored line: every line before it was under the head.
fn head_line_end(scan: &super::scan::Scan, head: &SignedHead) -> u64 {
    scan.dropped
        .iter()
        .find(|line| {
            line.entry
                .as_ref()
                .is_some_and(|entry| entry.envelope.seq == head.body.seq)
        })
        .map_or(scan.complete.len() as u64, |line| line.offset + line.len)
}

/// `map` with every name a `dropped` entry changes set back to what the last
/// `kept` entry naming it left, or taken out when no kept entry names it.
fn set_back(
    map: BTreeMap<String, String>,
    dropped: &[Entry],
    kept: &[Entry],
    carry: impl Fn(BTreeMap<String, String>, std::slice::Iter<'_, Entry>) -> BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    const UNSEEN: &str = "unseen";
    // The names a dropped entry changes: those carrying it over an empty map
    // puts, and those it takes out of the map.
    let mut touched: Vec<String> = carry(BTreeMap::new(), dropped.iter()).into_keys().collect();
    let removed = carry(map.clone(), dropped.iter());
    touched.extend(
        map.keys()
            .filter(|name| !removed.contains_key(*name))
            .cloned(),
    );
    touched.extend(
        map.iter()
            .filter(|(name, digest)| removed.get(*name).is_some_and(|after| after != *digest))
            .map(|(name, _)| name.clone()),
    );
    touched.sort();
    touched.dedup();
    let mut out = map;
    for name in touched {
        let probe = BTreeMap::from([(name.clone(), UNSEEN.to_owned())]);
        let left = carry(probe, kept.iter());
        match left.get(&name) {
            Some(value) if value != UNSEEN => {
                out.insert(name, value.clone());
            }
            _ => {
                out.remove(&name);
            }
        }
    }
    out
}

/// Write the marker, then the repaired log, then its head, then drop the
/// marker.
fn write_repaired(dir: &Path, log: &[u8], head: &SignedHead) -> Result<()> {
    let marker = Marker {
        log_digest: lillux::cas::sha256_hex(log),
        head: head.clone(),
    };
    lillux::atomic_write(&dir.join(REPAIR_MARKER), &serde_json::to_vec(&marker)?)
        .map_err(|error| anyhow!("write the repair marker: {error}"))?;
    lillux::atomic_write(&dir.join(super::store::LOG_FILE), log)
        .map_err(|error| anyhow!("write the repaired authority log: {error}"))?;
    finish(dir)
}

/// The repair entry the request with digest `request_digest` already wrote,
/// after finishing a repair a crash cut before its head. The caller holds the
/// state lock and the act lock. A log that cannot be read is a failure, never
/// "not repaired".
pub fn recorded(app_root: &Path, request_digest: &str) -> Result<Option<Envelope>> {
    let dir = authority_log_dir(app_root);
    finish(&dir)?;
    let scan = super::scan::scan(&dir)?;
    Ok(scan
        .kept
        .iter()
        .find(|entry| {
            entry.envelope.kind == REPAIR_KIND
                && entry
                    .body
                    .as_ref()
                    .and_then(|body| body.act.get("request_digest"))
                    .and_then(serde_json::Value::as_str)
                    == Some(request_digest)
        })
        .map(|entry| entry.envelope.clone()))
}

/// Finish a repair a crash interrupted: with the marker present, the head it
/// carries goes in place when the log is the repaired one, and the marker is
/// dropped either way. Nothing to do without a marker.
pub(super) fn finish(dir: &Path) -> Result<()> {
    let path = dir.join(REPAIR_MARKER);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let marker: Marker = serde_json::from_slice(&bytes).context("the repair marker")?;
    let log = match std::fs::read(dir.join(super::store::LOG_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if lillux::cas::sha256_hex(&log) == marker.log_digest {
        lillux::atomic_write(
            &dir.join(super::store::HEAD_FILE),
            &serde_json::to_vec(&marker.head)?,
        )
        .map_err(|error| anyhow!("write the repaired authority log's head: {error}"))?;
    }
    std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
#[path = "repair_tests.rs"]
mod tests;
