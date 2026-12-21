//! The one place an authority act is applied. It judges the act, writes the
//! change and its authority log entry as one transaction, and returns the
//! entry's envelope. Nothing else appends to the authority log.
//!
//! The change and its entry are separate files, so they are written in an
//! order that leaves one answer after a crash:
//! 1. each new file is written to the log's `pending/<seq>/<n>`, on the app
//!    root's filesystem, and synced; a file the act removes stages an empty
//!    marker;
//! 2. the entry, naming each target with its `before` and `after` digests,
//!    is appended and synced;
//! 3. in the act's order, each staged file is renamed onto its target, or
//!    its target removed, and the directory synced; then the staging
//!    directory goes.
//!
//! [`Applier::recover`] runs at open, under the state lock, and finishes or
//! discards what a crash left between those steps.
//!
//! Each act states how it is admitted ([`Admission`]). A stopped-node act is
//! judged by the one check as a stopped-node read. The node's genesis is
//! admitted only on a node whose first run has not completed. A retention
//! checkpoint ([`Applier::checkpoint`]) judges nothing: maintenance admits
//! the trim that writes it, and it changes no grant, role or policy.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use lillux::crypto::Ed25519SigningKey;
use serde_json::Value;

use crate::authority_log::trim::{Retention, TrimReport};
use crate::authority_log::{AuthorityLog, Body, Entry, Envelope};
use crate::grant_body::PrincipalId;
use crate::identity::{NodeIdentity, VerifiedAuthorizedKeyGrant};
use crate::state_lock::HeldStateLock;

mod recover;

pub use recover::RecoverReport;

/// The kind of a node's genesis grant entry.
pub const GENESIS_GRANT_KIND: &str = "genesis_grant";

/// The file a node's first run completes by writing; genesis is admitted
/// only before it exists.
fn init_completion_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("config/onboarding/init-completion.json")
}

/// How an act is admitted.
pub enum Admission<'a> {
    /// The signer of a stopped-node operation, judged by the one check on
    /// its grant for the operation's exact scope.
    Offline {
        authorized_keys_dir: &'a Path,
        node: &'a NodeIdentity,
        grant: &'a VerifiedAuthorizedKeyGrant,
        scope: &'a str,
        local_socket: bool,
    },
}

/// One file an act changes: its path under the app root, its new bytes
/// (none: the act removes it), and the digest it must hold now (none: it
/// must not exist), so an act worked out against one file never replaces
/// another.
#[derive(Debug, Clone)]
pub struct FileWrite {
    pub target: PathBuf,
    pub bytes: Option<Vec<u8>>,
    pub replaces: Option<String>,
}

impl FileWrite {
    /// Write `bytes` to `target`, which holds `replaces` now.
    pub fn put(target: PathBuf, bytes: Vec<u8>, replaces: Option<String>) -> Self {
        Self {
            target,
            bytes: Some(bytes),
            replaces,
        }
    }

    /// Remove `target`, which holds `replaces` now.
    pub fn remove(target: PathBuf, replaces: String) -> Self {
        Self {
            target,
            bytes: None,
            replaces: Some(replaces),
        }
    }
}

/// An act to apply.
#[derive(Debug, Clone)]
pub struct Act {
    pub kind: String,
    pub actor: PrincipalId,
    pub subject: Option<PrincipalId>,
    /// What the act did, as its log entry records it. The applier adds
    /// each file it changes, with its digests, as `files`.
    pub act: Value,
    /// The files the act changes, in the order they are published. The
    /// last one settles the act: its digests are the entry's `before` and
    /// `after`.
    pub writes: Vec<FileWrite>,
}

/// Why an act was not applied. Nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum ActRefusal {
    /// The one check refused the act's signer.
    #[error("{code}: {detail}")]
    Refused { code: &'static str, detail: String },
    /// Genesis on a node whose first run completed, or into a log that is
    /// not the start of this genesis.
    #[error("authority_act_genesis_refused: {0}")]
    Genesis(String),
    #[error(transparent)]
    Failed(#[from] anyhow::Error),
}

/// The node's own write context for an act: the app root, the state lock
/// the caller holds, the node key that signs the log head, the log's
/// retention, and the time.
pub struct Applier<'a> {
    pub app_root: &'a Path,
    pub held: &'a dyn HeldStateLock,
    pub node_key: &'a Ed25519SigningKey,
    pub retention: &'a Retention,
    pub now: u64,
}

impl Applier<'_> {
    fn open_log(&self) -> Result<AuthorityLog> {
        AuthorityLog::open(
            self.app_root,
            self.held,
            self.node_key,
            self.retention,
            self.now,
        )
    }

    /// The log's entries, read under the held lock.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        Ok(self.open_log()?.entries().to_vec())
    }

    /// Judge `act`, then write its change and its entry as one transaction.
    pub fn apply(&self, admission: Admission<'_>, act: Act) -> Result<Envelope, ActRefusal> {
        let mut envelopes = self.apply_each(admission, vec![act])?;
        Ok(envelopes.remove(0))
    }

    /// Judge the signer once, then apply `acts` in order, each its own
    /// transaction. A crash between two leaves the earlier ones applied;
    /// an operation whose rerun converges finishes the rest.
    pub fn apply_each(
        &self,
        admission: Admission<'_>,
        acts: Vec<Act>,
    ) -> Result<Vec<Envelope>, ActRefusal> {
        self.judge(&admission)?;
        let mut log = self.open_log()?;
        acts.into_iter()
            .map(|act| self.write(&mut log, act).map_err(ActRefusal::Failed))
            .collect()
    }

    fn judge(&self, admission: &Admission<'_>) -> Result<(), ActRefusal> {
        match admission {
            Admission::Offline {
                authorized_keys_dir,
                node,
                grant,
                scope,
                local_socket,
            } => crate::offline_admission::judge_offline_signer(
                self.app_root,
                authorized_keys_dir,
                node,
                self.now,
                grant,
                scope,
                *local_socket,
            )
            .map_err(|refusal| match refusal {
                crate::offline_admission::OfflineRefusal::Refused { code, detail } => {
                    ActRefusal::Refused { code, detail }
                }
                crate::offline_admission::OfflineRefusal::Condition(unmet) => ActRefusal::Refused {
                    code: "condition_unmet",
                    detail: unmet.to_string(),
                },
                crate::offline_admission::OfflineRefusal::Unavailable(detail) => {
                    ActRefusal::Failed(anyhow!("the signer cannot be judged now: {detail}"))
                }
            }),
        }
    }

    fn write(&self, log: &mut AuthorityLog, act: Act) -> Result<Envelope> {
        let Act {
            kind,
            actor,
            subject,
            mut act,
            writes,
        } = act;
        let mut planned = Vec::with_capacity(writes.len());
        for write in writes {
            let relative = relative_target(&write.target)?;
            if planned
                .iter()
                .any(|(other, _, _): &(PathBuf, _, _)| *other == relative)
            {
                bail!("an act changes {} once", relative.display());
            }
            let before = file_digest(&self.app_root.join(&relative))?;
            if before != write.replaces {
                bail!(
                    "authority_act_stale: {} changed after the act was worked out",
                    relative.display()
                );
            }
            planned.push((relative, before, write.bytes));
        }
        let (before, after) = planned.last().map_or((None, None), |(_, before, bytes)| {
            (
                before.clone(),
                bytes.as_deref().map(lillux::cas::sha256_hex),
            )
        });
        if planned.is_empty() {
            let body = Body {
                actor,
                subject,
                act,
                before,
                after,
            };
            return log.append(
                self.held,
                self.node_key,
                self.retention,
                self.now,
                &kind,
                body,
            );
        }
        let Value::Object(map) = &mut act else {
            bail!("an act that changes a file records its act as an object");
        };
        map.insert(
            "files".to_owned(),
            Value::Array(
                planned
                    .iter()
                    .map(|(relative, before, bytes)| {
                        serde_json::json!({
                            "file": relative.to_string_lossy(),
                            "before": before,
                            "after": bytes.as_deref().map(lillux::cas::sha256_hex),
                        })
                    })
                    .collect(),
            ),
        );
        let seq = log.entries().last().map_or(0, |entry| entry.envelope.seq) + 1;
        let staging = recover::staging_dir(self.app_root, seq);
        let staged = (|| {
            for (n, (_, _, bytes)) in planned.iter().enumerate() {
                write_synced(
                    &staging.join(n.to_string()),
                    bytes.as_deref().unwrap_or(&[]),
                )?;
            }
            recover::sync_dir(&staging)
        })();
        let appended = staged.and_then(|()| {
            log.append(
                self.held,
                self.node_key,
                self.retention,
                self.now,
                &kind,
                Body {
                    actor,
                    subject,
                    act,
                    before,
                    after,
                },
            )
        });
        let envelope = match appended {
            Ok(envelope) => envelope,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(error);
            }
        };
        for (n, (relative, _, bytes)) in planned.iter().enumerate() {
            let staged = staging.join(n.to_string());
            let target = self.app_root.join(relative);
            if bytes.is_some() {
                recover::publish(&staged, &target)?;
            } else {
                recover::unpublish(&staged, &target)?;
            }
        }
        recover::finish(self.app_root, &staging)?;
        Ok(envelope)
    }

    /// The node's genesis entries, `bodies` in order. Admitted only before
    /// the node's first run completes, into an empty log or the start of
    /// these same entries that a crashed first run left; it appends what
    /// is missing.
    pub fn genesis(&self, bodies: Vec<Body>) -> Result<(), ActRefusal> {
        if init_completion_path(self.app_root).exists() {
            return Err(ActRefusal::Genesis(
                "this node's first run has completed; genesis is written once".to_owned(),
            ));
        }
        let mut log = self.open_log()?;
        let held = log.entries().len();
        let is_prefix = held <= bodies.len()
            && log.entries().iter().zip(&bodies).all(|(entry, want)| {
                entry.envelope.kind == GENESIS_GRANT_KIND
                    && entry.body.as_ref().is_some_and(|body| {
                        body.subject == want.subject
                            && body.act == want.act
                            && body.after == want.after
                    })
            });
        if !is_prefix {
            return Err(ActRefusal::Genesis(format!(
                "authority_log_genesis_mismatch: the authority log holds {held} entries that \
                 are not the start of this node's genesis grants as their files stand; a first \
                 run writes into an empty log or resumes its own"
            )));
        }
        for body in bodies.into_iter().skip(held) {
            log.append(
                self.held,
                self.node_key,
                self.retention,
                self.now,
                GENESIS_GRANT_KIND,
                body,
            )?;
        }
        Ok(())
    }

    /// Apply the log's retention: the one act that judges nothing, because
    /// node maintenance admits the trim and a checkpoint changes no grant,
    /// role or policy. `node` is the node's identity, the checkpoint's actor.
    pub fn checkpoint(&self, node: &PrincipalId) -> Result<TrimReport> {
        let mut log = self.open_log()?;
        log.trim(self.held, self.node_key, node, *self.retention, self.now)
    }

    /// Finish or discard what a crash left between an act's steps.
    pub fn recover(&self) -> Result<RecoverReport> {
        let log = self.open_log()?;
        recover::recover(self.app_root, &log)
    }
}

/// A target under the app root, as a relative path with no `..`.
fn relative_target(target: &Path) -> Result<PathBuf> {
    if target.is_absolute()
        || target
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!(
            "an act writes a path under the app root with no `..`: {}",
            target.display()
        );
    }
    Ok(target.to_path_buf())
}

/// The digest of a file's bytes, or none when it does not exist.
pub(crate) fn file_digest(path: &Path) -> Result<Option<String>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(lillux::cas::sha256_hex(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let mut file =
        std::fs::File::create(path).with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests;
