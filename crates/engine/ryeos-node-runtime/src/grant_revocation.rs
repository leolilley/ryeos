//! The node-signed ledger of revoked authorized-key grants.
//!
//! Revoking a grant writes a tombstone named by the grant's digest (the
//! sha256 of the exact signed grant file) next to the grant directory, and
//! only then removes the grant file. The authorized-key funnel refuses any
//! grant whose digest has a tombstone, so a saved copy of a revoked grant
//! stays dead if it is put back. A fresh grant for the same key has new
//! bytes and therefore a new digest: re-granting is an explicit act that the
//! ledger does not block.
//!
//! The ledger is the `revoked` sibling of the grant directory, so a node
//! that relocates its grants relocates the ledger with them.
//!
//! A tombstone of schema 2 also records the revoked grant's public key, and
//! the ledger keeps one index entry per key, `keys/<fingerprint>.toml`, that
//! names the digest of that key's newest tombstone. Once the grant file is
//! gone, request authentication reads the index to find the tombstone, checks
//! the caller's signature against the key it records, and only then tells
//! the holder its grant was revoked. The index is never a record of its own:
//! the tombstone it names is read and verified before anything is answered,
//! and an index entry that is missing or does not verify changes no answer
//! but which refusal a verified holder sees.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::identity::NodeIdentity;

/// Schema of a tombstone body that records the revoked grant's public key.
pub const GRANT_TOMBSTONE_SCHEMA_VERSION: u32 = 2;

/// Schema of a tombstone written before tombstones recorded the key. It
/// still revokes; its holder is refused without being told why.
pub const GRANT_TOMBSTONE_KEYLESS_SCHEMA_VERSION: u32 = 1;

/// Schema of a key index entry.
pub const KEY_INDEX_SCHEMA_VERSION: u32 = 1;

/// The ledger's directory of key index entries.
pub const KEY_INDEX_DIR: &str = "keys";

/// Longest reason a tombstone records.
pub const MAX_REVOCATION_REASON_BYTES: usize = 1024;

/// A revocation record: the evidence that one exact grant was withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantTombstone {
    pub schema_version: u32,
    /// Fingerprint of the key the revoked grant authorized.
    pub fingerprint: String,
    /// Digest of the revoked grant file (`source_file_hash`).
    pub grant_digest: String,
    /// RFC 3339 UTC time of the revocation.
    pub revoked_at: String,
    /// Principal that revoked the grant, as `fp:<hex>`.
    pub revoked_by: String,
    pub reason: String,
    /// The revoked grant's public key, as its grant file spells it. Schema 2
    /// records it; a schema 1 tombstone has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// One key's entry in the ledger's index: the digest of the newest tombstone
/// of a grant for that key. Only an index; the tombstone it names is the
/// record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyIndexEntry {
    pub schema_version: u32,
    pub fingerprint: String,
    pub grant_digest: String,
}

/// The ledger directory that belongs to the grant directory `auth_dir`.
pub fn revocations_dir(auth_dir: &Path) -> PathBuf {
    auth_dir.with_file_name("revoked")
}

fn tombstone_name(grant_digest: &str) -> Result<String> {
    if !lillux::valid_hash(grant_digest) {
        bail!("grant digest is not a lowercase SHA-256 digest");
    }
    Ok(format!("{grant_digest}.toml"))
}

fn decode(body: &str, name: &str) -> Result<GrantTombstone> {
    let tombstone: GrantTombstone = toml::from_str(body)
        .with_context(|| format!("revocation tombstone {name} is malformed"))?;
    match (tombstone.schema_version, &tombstone.public_key) {
        (GRANT_TOMBSTONE_KEYLESS_SCHEMA_VERSION, None) => {}
        (GRANT_TOMBSTONE_SCHEMA_VERSION, Some(key)) => {
            let computed = lillux::crypto::PublicKey::parse(key)
                .with_context(|| format!("revocation tombstone {name} has a malformed key"))?
                .fingerprint()
                .to_hex();
            if computed != tombstone.fingerprint {
                bail!("revocation tombstone {name} records a key of another fingerprint");
            }
        }
        (GRANT_TOMBSTONE_KEYLESS_SCHEMA_VERSION, Some(_)) => {
            bail!("revocation tombstone {name} has schema_version 1 and a key")
        }
        (GRANT_TOMBSTONE_SCHEMA_VERSION, None) => {
            bail!("revocation tombstone {name} has schema_version 2 and no key")
        }
        (other, _) => bail!(
            "revocation tombstone {name} has schema_version {other}, expected \
             {GRANT_TOMBSTONE_KEYLESS_SCHEMA_VERSION} or {GRANT_TOMBSTONE_SCHEMA_VERSION}"
        ),
    }
    if format!("{}.toml", tombstone.grant_digest) != name {
        bail!("revocation tombstone {name} names a different grant digest");
    }
    Ok(tombstone)
}

/// The tombstone for `grant_digest`, if the ledger holds one. A tombstone
/// that cannot be verified is an error, never an absent one: a ledger that
/// cannot be trusted must not let a revoked grant authenticate.
pub fn read_tombstone(
    revocations_dir: &Path,
    grant_digest: &str,
    node: &NodeIdentity,
) -> Result<Option<GrantTombstone>> {
    let name = tombstone_name(grant_digest)?;
    let Some(directory) = lillux::PinnedDirectory::open(revocations_dir)? else {
        return Ok(None);
    };
    crate::remote_delegation::read_node_signed(&directory, &name, node)?
        .map(|body| decode(&body, &name))
        .transpose()
}

fn new_tombstone(
    fingerprint: &str,
    grant_digest: &str,
    revoked_by: &str,
    reason: &str,
    public_key: Option<&lillux::crypto::PublicKey>,
) -> GrantTombstone {
    GrantTombstone {
        schema_version: if public_key.is_some() {
            GRANT_TOMBSTONE_SCHEMA_VERSION
        } else {
            GRANT_TOMBSTONE_KEYLESS_SCHEMA_VERSION
        },
        fingerprint: fingerprint.to_owned(),
        grant_digest: grant_digest.to_owned(),
        revoked_at: lillux::time::iso8601_now(),
        revoked_by: revoked_by.to_owned(),
        reason: reason.to_owned(),
        public_key: public_key.map(lillux::crypto::PublicKey::to_tagged_string),
    }
}

/// Record a tombstone for the grant `grant_digest` of `fingerprint`, and,
/// when the grant's `public_key` is given, point the key's index entry at
/// it. Idempotent: an existing tombstone is kept and returned, because the
/// first revocation is the one that counts. A failure to write the index
/// entry fails the revocation, as a failure to write the tombstone does.
pub fn write_tombstone(
    revocations_dir: &Path,
    fingerprint: &str,
    grant_digest: &str,
    revoked_by: &str,
    reason: &str,
    public_key: Option<&lillux::crypto::PublicKey>,
    node: &NodeIdentity,
) -> Result<GrantTombstone> {
    let name = tombstone_name(grant_digest)?;
    let directory = lillux::PinnedDirectory::open_or_create(revocations_dir)?;
    let tombstone = match crate::remote_delegation::read_node_signed(&directory, &name, node)? {
        Some(body) => decode(&body, &name)?,
        None => {
            let tombstone =
                new_tombstone(fingerprint, grant_digest, revoked_by, reason, public_key);
            let body = toml::to_string(&tombstone).context("serialize revocation tombstone")?;
            crate::remote_delegation::write_node_signed(&directory, &name, &body, node)?;
            directory.sync()?;
            tombstone
        }
    };
    if tombstone.public_key.is_some() {
        let keys = lillux::PinnedDirectory::open_or_create(&key_index_dir(revocations_dir))?;
        let entry_name = key_index_name(&tombstone.fingerprint)?;
        let body = key_index_body(&tombstone)?;
        crate::remote_delegation::write_node_signed(&keys, &entry_name, &body, node)?;
        keys.sync()?;
    }
    Ok(tombstone)
}

/// The ledger's index directory of the ledger `revocations_dir`.
pub fn key_index_dir(revocations_dir: &Path) -> PathBuf {
    revocations_dir.join(KEY_INDEX_DIR)
}

fn key_index_name(fingerprint: &str) -> Result<String> {
    if !lillux::valid_hash(fingerprint) {
        bail!("fingerprint is not a lowercase SHA-256 digest");
    }
    Ok(format!("{fingerprint}.toml"))
}

fn key_index_body(tombstone: &GrantTombstone) -> Result<String> {
    toml::to_string(&KeyIndexEntry {
        schema_version: KEY_INDEX_SCHEMA_VERSION,
        fingerprint: tombstone.fingerprint.clone(),
        grant_digest: tombstone.grant_digest.clone(),
    })
    .context("serialize revocation key index entry")
}

/// The newest revocation of a grant for `fingerprint` that recorded the
/// grant's key, found through the key's index entry. `Ok(None)` when the key
/// has no index entry. An entry that does not verify, names another key, or
/// names a tombstone that is missing, does not verify, or records no key, is
/// an error: the caller keeps its plain refusal and logs the fault.
pub fn read_key_revocation(
    revocations_dir: &Path,
    fingerprint: &str,
    node: &NodeIdentity,
) -> Result<Option<GrantTombstone>> {
    let Ok(entry_name) = key_index_name(fingerprint) else {
        return Ok(None);
    };
    let Some(keys) = lillux::PinnedDirectory::open(&key_index_dir(revocations_dir))? else {
        return Ok(None);
    };
    let Some(body) = crate::remote_delegation::read_node_signed(&keys, &entry_name, node)? else {
        return Ok(None);
    };
    let entry: KeyIndexEntry = toml::from_str(&body)
        .with_context(|| format!("revocation key index entry {entry_name} is malformed"))?;
    if entry.schema_version != KEY_INDEX_SCHEMA_VERSION {
        bail!(
            "revocation key index entry {entry_name} has schema_version {}, expected \
             {KEY_INDEX_SCHEMA_VERSION}",
            entry.schema_version
        );
    }
    if entry.fingerprint != fingerprint {
        bail!("revocation key index entry {entry_name} names another key");
    }
    let tombstone =
        read_tombstone(revocations_dir, &entry.grant_digest, node)?.ok_or_else(|| {
            anyhow::anyhow!(
                "revocation key index entry {entry_name} names tombstone {} that the ledger does \
             not hold",
                entry.grant_digest
            )
        })?;
    if tombstone.fingerprint != fingerprint || tombstone.public_key.is_none() {
        bail!(
            "revocation key index entry {entry_name} names tombstone {} of another key or \
             without one",
            entry.grant_digest
        );
    }
    Ok(Some(tombstone))
}

/// A tombstone worked out but not written: its path in the ledger and its
/// node-signed bytes, and the key's index entry pointing at it, for the act
/// applier to write in the same act.
#[derive(Debug, Clone)]
pub struct PlannedTombstone {
    pub path: PathBuf,
    pub signed: Vec<u8>,
    pub tombstone: GrantTombstone,
    /// The key's index entry: its path, its node-signed bytes, and the digest
    /// of the entry there now (none when there is none).
    pub key_index: Option<PlannedKeyIndex>,
}

/// A key index entry worked out but not written.
#[derive(Debug, Clone)]
pub struct PlannedKeyIndex {
    pub path: PathBuf,
    pub signed: Vec<u8>,
    pub replaces: Option<String>,
}

impl PlannedTombstone {
    /// Every file the act writes, as (path, bytes, digest there now): the
    /// tombstone first, then the key's index entry.
    pub fn puts(&self) -> Vec<(PathBuf, Vec<u8>, Option<String>)> {
        let mut puts = vec![(self.path.clone(), self.signed.clone(), None)];
        if let Some(index) = &self.key_index {
            puts.push((
                index.path.clone(),
                index.signed.clone(),
                index.replaces.clone(),
            ));
        }
        puts
    }
}

/// The tombstone [`write_tombstone`] would write for the grant
/// `grant_digest` of `fingerprint`, without writing it.
pub fn plan_tombstone(
    revocations_dir: &Path,
    fingerprint: &str,
    grant_digest: &str,
    revoked_by: &str,
    reason: &str,
    public_key: Option<&lillux::crypto::PublicKey>,
    node: &NodeIdentity,
) -> Result<PlannedTombstone> {
    let name = tombstone_name(grant_digest)?;
    let tombstone = new_tombstone(fingerprint, grant_digest, revoked_by, reason, public_key);
    let body = toml::to_string(&tombstone).context("serialize revocation tombstone")?;
    let signed = lillux::signature::sign_content(&body, node.signing_key(), "#", None);
    let key_index = match &tombstone.public_key {
        None => None,
        Some(_) => {
            let path = key_index_dir(revocations_dir).join(key_index_name(fingerprint)?);
            let body = key_index_body(&tombstone)?;
            Some(PlannedKeyIndex {
                replaces: crate::act_applier::file_digest(&path)?,
                signed: lillux::signature::sign_content(&body, node.signing_key(), "#", None)
                    .into_bytes(),
                path,
            })
        }
    };
    Ok(PlannedTombstone {
        path: revocations_dir.join(name),
        signed: signed.into_bytes(),
        tombstone,
        key_index,
    })
}

/// What reading one ledger entry found.
#[derive(Debug, Clone)]
pub enum TombstoneState {
    Sound(Box<GrantTombstone>),
    /// Unsigned, tampered, signed by another key, or malformed.
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct TombstoneInspection {
    /// The ledger file name.
    pub name: String,
    pub state: TombstoneState,
}

/// Read every ledger entry without failing on the first bad one. The doctor
/// uses it; request authentication reads exactly one entry through
/// [`read_tombstone`].
pub fn inspect_tombstones(
    revocations_dir: &Path,
    node: &NodeIdentity,
) -> Result<Vec<TombstoneInspection>> {
    let Some(directory) = lillux::PinnedDirectory::open(revocations_dir)? else {
        return Ok(Vec::new());
    };
    let mut names = directory
        .entries_no_follow()?
        .into_iter()
        .map(|entry| entry.name.to_string_lossy().into_owned())
        .filter(|name| name != KEY_INDEX_DIR)
        .collect::<Vec<_>>();
    names.sort();
    let mut inspections = Vec::with_capacity(names.len());
    for name in names {
        let state = match name.strip_suffix(".toml") {
            Some(digest) if lillux::valid_hash(digest) => {
                match crate::remote_delegation::read_node_signed(&directory, &name, node) {
                    Ok(Some(body)) => match decode(&body, &name) {
                        Ok(tombstone) => TombstoneState::Sound(Box::new(tombstone)),
                        Err(error) => TombstoneState::Invalid(format!("{error:#}")),
                    },
                    Ok(None) => TombstoneState::Invalid("the entry vanished while listing".into()),
                    Err(error) => TombstoneState::Invalid(format!("{error:#}")),
                }
            }
            _ => TombstoneState::Invalid(format!(
                "`{name}` is not a `<grant digest>.toml` tombstone"
            )),
        };
        inspections.push(TombstoneInspection { name, state });
    }
    Ok(inspections)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(dir: &Path) -> NodeIdentity {
        NodeIdentity::create(&dir.join("node.pem")).unwrap()
    }

    #[test]
    fn ledger_is_the_revoked_sibling_of_the_grant_directory() {
        assert_eq!(
            revocations_dir(Path::new("/n/.ryeos/node/auth/authorized_keys")),
            Path::new("/n/.ryeos/node/auth/revoked")
        );
    }

    #[test]
    fn tombstone_round_trips_and_first_revocation_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        let digest = "a".repeat(64);
        let first = write_tombstone(
            &dir,
            &"b".repeat(64),
            &digest,
            "fp:op",
            "stolen",
            None,
            &node,
        )
        .unwrap();
        let second = write_tombstone(
            &dir,
            &"b".repeat(64),
            &digest,
            "fp:other",
            "again",
            None,
            &node,
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(read_tombstone(&dir, &digest, &node).unwrap(), Some(first));
        assert_eq!(read_tombstone(&dir, &"c".repeat(64), &node).unwrap(), None);
    }

    #[test]
    fn tampered_tombstone_is_an_error_not_an_absence() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        let digest = "a".repeat(64);
        write_tombstone(
            &dir,
            &"b".repeat(64),
            &digest,
            "fp:op",
            "stolen",
            None,
            &node,
        )
        .unwrap();
        let path = dir.join(format!("{digest}.toml"));
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("stolen", "mislaid")).unwrap();
        assert!(read_tombstone(&dir, &digest, &node).is_err());
        let inspected = inspect_tombstones(&dir, &node).unwrap();
        assert!(matches!(inspected[0].state, TombstoneState::Invalid(_)));
    }

    fn holder_key() -> lillux::crypto::PublicKey {
        lillux::crypto::Ed25519SigningKey::from_seed(&[9u8; 32]).public_key()
    }

    #[test]
    fn a_keyed_tombstone_is_schema_2_and_the_index_finds_it() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        let key = holder_key();
        let fp = key.fingerprint().to_hex();
        let digest = "a".repeat(64);
        let written =
            write_tombstone(&dir, &fp, &digest, "fp:op", "stolen", Some(&key), &node).unwrap();
        assert_eq!(written.schema_version, GRANT_TOMBSTONE_SCHEMA_VERSION);
        assert_eq!(written.public_key, Some(key.to_tagged_string()));
        assert_eq!(
            read_tombstone(&dir, &digest, &node).unwrap(),
            Some(written.clone())
        );
        assert_eq!(
            read_key_revocation(&dir, &fp, &node).unwrap(),
            Some(written)
        );
        assert_eq!(
            read_key_revocation(&dir, &"c".repeat(64), &node).unwrap(),
            None
        );
        // The index directory is not a tombstone to the doctor.
        let inspected = inspect_tombstones(&dir, &node).unwrap();
        assert_eq!(inspected.len(), 1);
        assert!(matches!(inspected[0].state, TombstoneState::Sound(_)));
    }

    #[test]
    fn a_keyless_tombstone_is_schema_1_and_has_no_index_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        let fp = holder_key().fingerprint().to_hex();
        let written =
            write_tombstone(&dir, &fp, &"a".repeat(64), "fp:op", "old", None, &node).unwrap();
        assert_eq!(
            written.schema_version,
            GRANT_TOMBSTONE_KEYLESS_SCHEMA_VERSION
        );
        assert_eq!(read_key_revocation(&dir, &fp, &node).unwrap(), None);
    }

    #[test]
    fn an_index_entry_that_does_not_verify_or_dangles_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        let key = holder_key();
        let fp = key.fingerprint().to_hex();
        let digest = "a".repeat(64);
        write_tombstone(&dir, &fp, &digest, "fp:op", "stolen", Some(&key), &node).unwrap();
        let entry = key_index_dir(&dir).join(format!("{fp}.toml"));
        let text = std::fs::read_to_string(&entry).unwrap();
        std::fs::write(&entry, text.replace(&digest, &"b".repeat(64))).unwrap();
        assert!(read_key_revocation(&dir, &fp, &node).is_err(), "tampered");
        std::fs::write(&entry, &text).unwrap();
        std::fs::remove_file(dir.join(format!("{digest}.toml"))).unwrap();
        assert!(read_key_revocation(&dir, &fp, &node).is_err(), "dangling");
    }

    #[test]
    fn a_key_index_that_cannot_be_written_fails_the_revocation() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(key_index_dir(&dir), b"not a directory").unwrap();
        let key = holder_key();
        let fp = key.fingerprint().to_hex();
        assert!(
            write_tombstone(&dir, &fp, &"a".repeat(64), "fp:op", "x", Some(&key), &node).is_err()
        );
    }

    #[test]
    fn a_planned_tombstone_puts_its_index_entry_in_the_same_act() {
        let tmp = tempfile::tempdir().unwrap();
        let node = node(tmp.path());
        let dir = tmp.path().join("revoked");
        let key = holder_key();
        let fp = key.fingerprint().to_hex();
        let planned =
            plan_tombstone(&dir, &fp, &"a".repeat(64), "fp:op", "x", Some(&key), &node).unwrap();
        let puts = planned.puts();
        assert_eq!(puts.len(), 2);
        assert_eq!(puts[0].0, dir.join(format!("{}.toml", "a".repeat(64))));
        assert_eq!(puts[1].0, key_index_dir(&dir).join(format!("{fp}.toml")));
        assert_eq!(puts[1].2, None);
        let keyless =
            plan_tombstone(&dir, &fp, &"a".repeat(64), "fp:op", "x", None, &node).unwrap();
        assert_eq!(keyless.puts().len(), 1);
    }
}
