//! The log's files: `log.jsonl`, one entry per line, and `head.json`, the
//! signed head. An append writes and flushes the line, then replaces the head
//! (write and rename); both happen under the node's state lock.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use lillux::crypto::{Ed25519SigningKey, PublicKey};

use super::pin::Fetched;
use super::{
    Body, CHECKPOINT_KIND, Checkpoint, Entry, Envelope, GENESIS_PREV, HeadBody, LogError,
    SignedHead, authority_log_dir,
};
use crate::state_lock::HeldStateLock;

const LOG_FILE: &str = "log.jsonl";
const HEAD_FILE: &str = "head.json";

/// The envelope window a head states when the log has none to carry yet.
/// An append and the repair at open carry the window the current head
/// states, so they need no policy; only the log's first head takes this
/// one, and only a trim sets a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstWindow(pub Option<u64>);

impl From<&super::trim::Retention> for FirstWindow {
    fn from(retention: &super::trim::Retention) -> Self {
        Self(Some(retention.envelope_retention_secs))
    }
}

/// A node's authority log, loaded and verified.
#[derive(Debug)]
pub struct AuthorityLog {
    dir: PathBuf,
    app_root: PathBuf,
    entries: Vec<Entry>,
    head: Option<SignedHead>,
}

impl AuthorityLog {
    /// Open the log to write it. A partial last line (a crash mid-append) is
    /// cut. Complete, verifying entries past the head (a crash between the
    /// append and the head) are kept and a new head is signed. Anything else
    /// that does not verify is [`LogError::ChainBroken`], and the log is not
    /// opened for writing.
    pub fn open(
        app_root: &Path,
        held: &dyn HeldStateLock,
        node_key: &Ed25519SigningKey,
        first_window: impl Into<FirstWindow>,
        now: u64,
    ) -> Result<Self> {
        held.ensure_protects_app_root(app_root)?;
        let dir = authority_log_dir(app_root);
        let mut log = Self::load(app_root, &dir, &node_key.public_key(), true)?;
        let head_seq = log.head.as_ref().map_or(0, |head| head.body.seq);
        let records_no_roles = log.head.as_ref().is_some_and(|head| {
            head.body.node_roles.is_none() || head.body.node_policies.is_none()
        });
        if log.last_seq() > head_seq || records_no_roles {
            let window = log.window(first_window.into())?;
            log.write_head(node_key, window, now)?;
        }
        Ok(log)
    }

    /// Open the log to read it: entries past the head are not shown, and
    /// nothing is repaired.
    pub fn open_read(app_root: &Path, node_key: &PublicKey) -> Result<Self> {
        let dir = authority_log_dir(app_root);
        let mut log = Self::load(app_root, &dir, node_key, false)?;
        let head_seq = log.head.as_ref().map_or(0, |head| head.body.seq);
        log.entries.retain(|entry| entry.envelope.seq <= head_seq);
        Ok(log)
    }

    fn load(app_root: &Path, dir: &Path, node_key: &PublicKey, repair: bool) -> Result<Self> {
        let log_path = dir.join(LOG_FILE);
        let text = match std::fs::read(&log_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("read {}", log_path.display()));
            }
        };
        let complete = match text.iter().rposition(|byte| *byte == b'\n') {
            Some(last) => last + 1,
            None => 0,
        };
        if complete < text.len() && repair {
            // A crash cut the last append short: that line was never
            // covered by a head.
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&log_path)
                .with_context(|| format!("open {}", log_path.display()))?;
            file.set_len(complete as u64)?;
            file.sync_all()?;
        }
        let mut entries = Vec::new();
        for line in text[..complete].split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            let entry: Entry = serde_json::from_slice(line).map_err(|error| {
                anyhow!(LogError::ChainBroken {
                    seq: entries.last().map_or(0, |entry: &Entry| entry.envelope.seq) + 1,
                    reason: format!("an entry does not parse: {error}"),
                })
            })?;
            entries.push(entry);
        }
        for entry in &entries {
            if entry.envelope.kind == CHECKPOINT_KIND
                && let Some(body) = &entry.body
                && let Err(error) = serde_json::from_value::<Checkpoint>(body.act.clone())
            {
                return Err(LogError::CheckpointOldForm {
                    seq: entry.envelope.seq,
                    reason: error.to_string(),
                }
                .into());
            }
        }
        verify_chain(&entries)?;
        let head = read_head(dir)?;
        if let Some(head) = &head {
            head.verify(node_key)?;
            let at = entries
                .iter()
                .find(|entry| entry.envelope.seq == head.body.seq)
                .ok_or_else(|| LogError::ChainBroken {
                    seq: head.body.seq,
                    reason: "the head names an entry the log does not hold".to_owned(),
                })?;
            if at.envelope.hash()? != head.body.envelope_hash {
                return Err(LogError::ChainBroken {
                    seq: head.body.seq,
                    reason: "the head's hash is not its entry's".to_owned(),
                }
                .into());
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            app_root: app_root.to_path_buf(),
            entries,
            head,
        })
    }

    pub(super) fn ensure_held(&self, held: &dyn HeldStateLock) -> Result<()> {
        held.ensure_protects_app_root(&self.app_root)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn head(&self) -> Option<&SignedHead> {
        self.head.as_ref()
    }

    fn last_seq(&self) -> u64 {
        self.entries.last().map_or(0, |entry| entry.envelope.seq)
    }

    /// Append one act and sign the new head. The caller is a named writer:
    /// the node's genesis or the act applier.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        held: &dyn HeldStateLock,
        node_key: &Ed25519SigningKey,
        first_window: impl Into<FirstWindow>,
        now: u64,
        kind: &str,
        body: Body,
    ) -> Result<Envelope> {
        self.ensure_held(held)?;
        let window = self.window(first_window.into())?;
        let entry = self.next_entry(now, kind, body)?;
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("create {}", self.dir.display()))?;
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        let path = self.dir.join(LOG_FILE);
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        file.write_all(&line)?;
        file.sync_all()?;
        let envelope = entry.envelope.clone();
        self.entries.push(entry);
        self.write_head(node_key, window, now)?;
        Ok(envelope)
    }

    /// The window a new head states: the current head's, or `first` when
    /// the log has no head yet.
    fn window(&self, first: FirstWindow) -> Result<u64> {
        match (&self.head, first.0) {
            (Some(head), _) => Ok(head.body.envelope_window_secs),
            (None, Some(first)) => Ok(first),
            (None, None) => anyhow::bail!(
                "authority_log_window_unknown: the authority log has no head yet, so its first \
                 entry needs the window the node's policy declares"
            ),
        }
    }

    pub(super) fn next_entry(&self, now: u64, kind: &str, body: Body) -> Result<Entry> {
        let prev = match self.entries.last() {
            Some(last) => last.envelope.hash()?,
            None => GENESIS_PREV.to_owned(),
        };
        Ok(Entry {
            envelope: Envelope {
                seq: self.last_seq() + 1,
                prev,
                entry_digest: body.digest()?,
                time: now,
                kind: kind.to_owned(),
            },
            body: Some(body),
        })
    }

    /// Replace the whole log with `entries` (write and rename), then sign
    /// the head. Used by a trim.
    pub(super) fn rewrite(
        &mut self,
        node_key: &Ed25519SigningKey,
        entries: Vec<Entry>,
        envelope_window_secs: u64,
        now: u64,
    ) -> Result<()> {
        verify_chain(&entries)?;
        let mut bytes = Vec::new();
        for entry in &entries {
            bytes.extend(serde_json::to_vec(entry)?);
            bytes.push(b'\n');
        }
        std::fs::create_dir_all(&self.dir)?;
        lillux::atomic_write(&self.dir.join(LOG_FILE), &bytes)
            .map_err(|error| anyhow!("rewrite the authority log: {error}"))?;
        self.entries = entries;
        self.write_head(node_key, envelope_window_secs, now)
    }

    fn write_head(
        &mut self,
        node_key: &Ed25519SigningKey,
        envelope_window_secs: u64,
        now: u64,
    ) -> Result<()> {
        let Some(last) = self.entries.last() else {
            return Ok(());
        };
        // The roles the log last stated, carried like the window, changed
        // only by the role acts this head newly covers. The disk is read only
        // for a log's first head and for a head signed before the log
        // recorded roles.
        let stated = match self
            .head
            .as_ref()
            .and_then(|head| head.body.node_roles.clone())
        {
            Some(roles) => roles,
            None => {
                super::node_roles::node_roles_at_first_head(&self.app_root, &node_key.public_key())?
            }
        };
        let covered = self.head.as_ref().map_or(0, |head| head.body.seq);
        let node_roles = super::node_roles::carry(
            stated,
            self.entries
                .iter()
                .filter(|entry| entry.envelope.seq > covered),
        );
        // The policy files, carried the same way.
        let stated_policies = match self
            .head
            .as_ref()
            .and_then(|head| head.body.node_policies.clone())
        {
            Some(policies) => policies,
            None => super::node_policies::node_policies_at_first_head(&self.app_root)?,
        };
        let node_policies = super::node_policies::carry(
            stated_policies,
            self.entries
                .iter()
                .filter(|entry| entry.envelope.seq > covered),
        );
        let head = SignedHead::sign(
            HeadBody {
                seq: last.envelope.seq,
                envelope_hash: last.envelope.hash()?,
                time: now,
                envelope_window_secs,
                node_roles: Some(node_roles),
                node_policies: Some(node_policies),
            },
            node_key,
        )?;
        std::fs::create_dir_all(&self.dir)?;
        lillux::atomic_write(&self.dir.join(HEAD_FILE), &serde_json::to_vec(&head)?)
            .map_err(|error| anyhow!("write the authority log head: {error}"))?;
        self.head = Some(head);
        Ok(())
    }

    /// The size of the stored log in bytes.
    pub fn stored_bytes(&self) -> Result<u64> {
        match std::fs::metadata(self.dir.join(LOG_FILE)) {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(error.into()),
        }
    }

    /// What a client fetches to check its pin: the envelopes from `from`
    /// (or the first kept, if later) to the head, and the newest checkpoint.
    pub fn fetch_from(&self, from: u64) -> Option<Fetched> {
        let head = self.head.clone()?;
        let envelopes = self
            .entries
            .iter()
            .map(|entry| &entry.envelope)
            .filter(|envelope| envelope.seq >= from && envelope.seq <= head.body.seq)
            .cloned()
            .collect();
        Some(Fetched {
            head,
            envelopes,
            checkpoint: newest_checkpoint(&self.entries),
        })
    }
}

pub(super) fn read_head(dir: &Path) -> Result<Option<SignedHead>> {
    let path = dir.join(HEAD_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|error| {
            LogError::ChainBroken {
                seq: 0,
                reason: format!("the head does not parse: {error}"),
            }
        })?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

/// The act of the newest checkpoint entry `entries` hold.
pub(super) fn newest_checkpoint(entries: &[Entry]) -> Option<Checkpoint> {
    entries
        .iter()
        .rev()
        .filter(|entry| entry.envelope.kind == CHECKPOINT_KIND)
        .find_map(|entry| serde_json::from_value(entry.body.as_ref()?.act.clone()).ok())
}

/// Check every link, every kept body's digest, and that a log starting past
/// seq 1 holds the checkpoint that names the envelope before its first.
pub(super) fn verify_chain(entries: &[Entry]) -> Result<(), LogError> {
    let broken = |seq: u64, reason: &str| LogError::ChainBroken {
        seq,
        reason: reason.to_owned(),
    };
    let Some(first) = entries.first() else {
        return Ok(());
    };
    if first.envelope.seq == 1 {
        if first.envelope.prev != GENESIS_PREV {
            return Err(broken(1, "the first entry does not start the chain"));
        }
    } else {
        let named = entries
            .iter()
            .filter(|entry| entry.envelope.kind == CHECKPOINT_KIND)
            .filter_map(|entry| {
                serde_json::from_value::<Checkpoint>(entry.body.as_ref()?.act.clone()).ok()
            })
            .any(|checkpoint| {
                checkpoint.trimmed_through + 1 == first.envelope.seq
                    && checkpoint.trimmed_hash == first.envelope.prev
            });
        if !named {
            return Err(broken(
                first.envelope.seq,
                "the log starts past seq 1 and no checkpoint names what it trimmed",
            ));
        }
    }
    for (index, entry) in entries.iter().enumerate() {
        let seq = entry.envelope.seq;
        if index > 0 {
            let before = &entries[index - 1].envelope;
            if seq != before.seq + 1 {
                return Err(broken(seq, "a sequence number is skipped or repeated"));
            }
            let hash = before
                .hash()
                .map_err(|_| broken(seq, "the previous envelope has no hash"))?;
            if entry.envelope.prev != hash {
                return Err(broken(seq, "the link to the previous envelope differs"));
            }
        }
        if let Some(body) = &entry.body {
            let digest = body
                .digest()
                .map_err(|_| broken(seq, "the body has no digest"))?;
            if digest != entry.envelope.entry_digest {
                return Err(broken(seq, "the body is not the one its envelope names"));
            }
        }
        if entry.envelope.kind == CHECKPOINT_KIND && entry.body.is_none() {
            return Err(broken(seq, "a checkpoint's body is never removed"));
        }
    }
    Ok(())
}
