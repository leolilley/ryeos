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
//! judged by the one check as a stopped-node read. A key's first contact is
//! admitted by the running node under its signed open role. A live act is
//! judged by the gate's record of the call, judged again ([`LiveAct`]). The node's genesis is
//! admitted only on a node whose first run has not completed. A retention
//! checkpoint ([`Applier::checkpoint`]) judges nothing: maintenance admits
//! the trim that writes it, and it changes no grant, role or policy.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use lillux::crypto::Ed25519SigningKey;
use serde_json::Value;

use crate::authority_log::trim::{Retention, TrimReport};
use crate::authority_log::{AuthorityLog, Body, Entry, Envelope, FirstWindow};
use crate::grant_body::PrincipalId;
use crate::identity::{NodeIdentity, VerifiedAuthorizedKeyGrant};
use crate::state_lock::HeldStateLock;

mod act_lock;
mod enrolment;
#[cfg(feature = "test-support")]
mod fixture;
mod last_holder;
mod live;
mod log_repair;
mod recover;
mod rotate;
mod token_claim;
mod top_up;

pub use enrolment::{EnrolmentAct, EnrolmentFacts, EnrolmentJudge, EnrolmentRefusal, OwnerGrant};
pub use last_holder::{
    GRANT_ISSUING_OPERATIONS, GRANT_ISSUING_SERVICES, HOLDERS_UNAVAILABLE_CODE, LAST_HOLDER_CODE,
    POLICY_UNAVAILABLE_CODE, Power, ROLE_CHANGE_OPERATION, SEAL_FIELD, SEAL_NOT_ALLOWED_CODE,
    SEAL_NOT_NEEDED_CODE, SEALED_FIELD,
};
pub use live::{LiveAct, LiveHolding, LiveHoldings};
pub use log_repair::LogRepairRefusal;
pub use recover::RecoverReport;
pub use rotate::{GrantRotation, ROTATE_KIND};
pub use token_claim::{
    MinterFacts, MinterRefusal, TOKEN_INVALID_CODE, TokenClaim, TokenMinterJudge,
};
pub use top_up::{SignedTopUp, TOP_UP_KIND, TopUpStatement, confirmation_digest};

/// The kind of a node's genesis grant entry.
pub const GENESIS_GRANT_KIND: &str = "genesis_grant";

/// The kind of a log entry that issues a grant.
pub const GRANT_ISSUE_KIND: &str = "grant_issue";

/// The kind of a log entry that ends a grant.
pub const GRANT_WITHDRAW_KIND: &str = "grant_withdraw";

/// The kind of a log entry that renews a grant: its file is replaced by one
/// with a later expiry.
pub const GRANT_RENEW_KIND: &str = "grant_renew";

/// The kind of a log entry that ends a grant early, keeping its file as the
/// record that it ended.
pub const GRANT_END_KIND: &str = "grant_end";

/// The last-holder check alone, on `writes` as an act would make them, at
/// `now`, writing nothing. The applier runs it on every act; a stopped-node
/// command runs it before it stages a change the node applies as an act at
/// its next start, so the refusal reaches the person at the command.
/// `authorized_keys_dir` is as on [`Applier`]. With `seal`, the writes are
/// judged as an act that asks to seal the node; the powers it would seal are
/// returned.
pub fn judge_last_holder_alone(
    app_root: &Path,
    authorized_keys_dir: Option<&Path>,
    node: &NodeIdentity,
    now: u64,
    writes: &[&FileWrite],
    seal: bool,
) -> Result<Vec<Power>, ActRefusal> {
    let auth_dir = match authorized_keys_dir {
        Some(dir) => dir.to_path_buf(),
        None => crate::config::Config::stored_authorized_keys_dir(app_root)?,
    };
    last_holder::judge(app_root, &auth_dir, node, now, writes, seal)
}

/// Whether `act` asks to seal the node: its entry carries `seal: true`.
fn asks_to_seal(act: &Act) -> bool {
    act.act.get(last_holder::SEAL_FIELD) == Some(&Value::Bool(true))
}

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
    /// A key's first contact, admitted by the running node itself under the
    /// role its signed `caller_roles.unknown_key.open` names. The caller has
    /// judged that role, its capabilities and its bound against the live
    /// policy and this log; nothing here has a signer to judge.
    OpenContact,
    /// An act of an operation the one service gate already judged: the gate
    /// admitted the caller's grant for the operation's capability before the
    /// handler ran, so the applier judges nothing more.
    Gated,
    /// The caller of a live service, as its handler context recorded the
    /// call: judged again by the applier ([`LiveAct`]).
    Live(LiveAct<'a>),
    /// A key enrolling itself, or renewing its enrolment, under the node's
    /// policy: judged against the log and what the node holds now
    /// ([`EnrolmentAct`]).
    Enrolment(EnrolmentAct<'a>),
    /// A key claiming a one-time admission token: judged against the token
    /// file, the log and the token's minter, and the claim's grant is
    /// written as the act that spends the token ([`TokenClaim`]).
    Token(TokenClaim<'a>),
}

/// One path an act changes: where it is under the app root, the change,
/// and the digest it must hold now (none: it must not exist), so an act
/// worked out against one file never replaces another. A directory's
/// digest is [`tree_digest`]'s.
#[derive(Debug, Clone)]
pub struct FileWrite {
    pub target: PathBuf,
    pub change: Change,
    pub replaces: Option<String>,
}

/// What an act does to one path.
#[derive(Debug, Clone)]
pub enum Change {
    /// Write these bytes as the file.
    Put(Vec<u8>),
    /// Remove the file.
    Remove,
    /// Put the directory the caller built, at this path under the app root
    /// beside the target, in the target's place in one exchange, so the
    /// target is whole at every instant. It stays where it was built until
    /// then; the log's staging holds only a marker for it.
    Tree(PathBuf),
}

impl Change {
    fn name(&self) -> &'static str {
        match self {
            Self::Put(_) => "put",
            Self::Remove => "remove",
            Self::Tree(_) => "tree",
        }
    }
}

impl FileWrite {
    /// Write `bytes` to `target`, which holds `replaces` now.
    pub fn put(target: PathBuf, bytes: Vec<u8>, replaces: Option<String>) -> Self {
        Self {
            target,
            change: Change::Put(bytes),
            replaces,
        }
    }

    /// Remove `target`, which holds `replaces` now.
    pub fn remove(target: PathBuf, replaces: String) -> Self {
        Self {
            target,
            change: Change::Remove,
            replaces: Some(replaces),
        }
    }

    /// Put the built directory `tree` in the place of the directory
    /// `target`, which holds `replaces` now.
    pub fn tree(target: PathBuf, tree: PathBuf, replaces: Option<String>) -> Self {
        Self {
            target,
            change: Change::Tree(tree),
            replaces,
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
/// retention when the node's policy declares one, and the time.
///
/// An act needs no retention: its entry carries the window the log's head
/// already states. Only the log's first head (genesis) and a trim read it,
/// so an act still applies on a node whose policy does not load.
pub struct Applier<'a> {
    pub app_root: &'a Path,
    /// The directory the node's grant files are in, as the daemon was started
    /// with it; none: the node's stored one, as a stopped node and a daemon
    /// started without one read it. The last-holder check reads it.
    pub authorized_keys_dir: Option<&'a Path>,
    pub held: &'a dyn HeldStateLock,
    pub node_key: &'a Ed25519SigningKey,
    pub retention: Option<&'a Retention>,
    pub now: u64,
}

impl Applier<'_> {
    fn first_window(&self) -> FirstWindow {
        FirstWindow(
            self.retention
                .map(|retention| retention.envelope_retention_secs),
        )
    }

    fn open_log(&self) -> Result<AuthorityLog> {
        let log = AuthorityLog::open(
            self.app_root,
            self.held,
            self.node_key,
            self.first_window(),
            self.now,
        )?;
        // The open verified the whole chain and signed a head at its last
        // entry: a role read refuses any head behind it from now on.
        if let Some(head) = log.head() {
            crate::authority_log::node_roles::raise_head_floor(self.app_root, head.body.seq);
        }
        Ok(log)
    }

    /// Open the log to write it, after settling what a crash left staged,
    /// so no entry is ever appended over an unsettled act.
    fn open_settled(&self) -> Result<AuthorityLog> {
        let log = self.open_log()?;
        recover::recover(self.app_root, &log)?;
        Ok(log)
    }

    /// Finish what a crash left staged, under the held lock, before anything
    /// reads the files an act changes.
    pub fn settle(&self) -> Result<()> {
        let _held = act_lock::take(self.app_root)?;
        self.open_settled().map(|_| ())
    }

    /// The log's head, verified under the node key and against the stored
    /// chain, read under the held lock after settling what a crash left
    /// staged.
    pub fn head(&self) -> Result<Option<crate::authority_log::SignedHead>> {
        let _held = act_lock::take(self.app_root)?;
        Ok(self.open_settled()?.head().cloned())
    }

    /// The log's entries, read under the held lock.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        // Opening the log can settle a crash's leftovers, a write.
        let _held = act_lock::take(self.app_root)?;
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
        // The act is judged and written under one lock, so what it was
        // judged on is what holds when it is written.
        let _held = act_lock::take(self.app_root).map_err(ActRefusal::Failed)?;
        let mut acts = acts;
        self.judge(&admission, &mut acts)?;
        self.judge_last_holder(&mut acts)?;
        let mut log = self.open_settled()?;
        acts.into_iter()
            .map(|act| self.write(&mut log, act).map_err(ActRefusal::Failed))
            .collect()
    }

    /// Refuse `acts` if they would leave a power with no live holder
    /// ([`last_holder`]), unless one of them seals the node as its policy
    /// allows: then each act that asked to seal records the powers it left
    /// with no holder. Every act that writes grants or roles passes here.
    fn judge_last_holder(&self, acts: &mut [Act]) -> Result<(), ActRefusal> {
        let node = NodeIdentity::from_signing_key(self.node_key.clone())?;
        let seal = acts.iter().any(asks_to_seal);
        let writes: Vec<&FileWrite> = acts.iter().flat_map(|act| &act.writes).collect();
        let auth_dir = self.grants_dir()?;
        let sealed = last_holder::judge(self.app_root, &auth_dir, &node, self.now, &writes, seal)?;
        if !sealed.is_empty() {
            let names: Vec<&str> = sealed.iter().map(|power| power.as_str()).collect();
            for act in acts.iter_mut().filter(|act| asks_to_seal(act)) {
                if let Some(entry) = act.act.as_object_mut() {
                    entry.insert(
                        last_holder::SEALED_FIELD.to_owned(),
                        serde_json::json!(names),
                    );
                }
            }
        }
        Ok(())
    }

    fn grants_dir(&self) -> Result<PathBuf> {
        match self.authorized_keys_dir {
            Some(dir) => Ok(dir.to_path_buf()),
            None => crate::config::Config::stored_authorized_keys_dir(self.app_root),
        }
    }

    fn judge(&self, admission: &Admission<'_>, acts: &mut [Act]) -> Result<(), ActRefusal> {
        match admission {
            // The one service gate judged the caller's grant before the handler ran.
            Admission::Gated => Ok(()),
            Admission::Live(live) => live::judge(live, acts),
            Admission::Enrolment(enrolment) => {
                enrolment::judge(enrolment, &self.open_log()?, self.now, acts)
            }
            Admission::Token(claim) => {
                token_claim::judge(claim, self.app_root, &self.open_log()?, self.now, acts)
            }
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
            // The caller judged the open role against the live policy and the log.
            Admission::OpenContact => Ok(()),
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
        let mut planned: Vec<(PathBuf, Option<String>, Option<String>, Change)> =
            Vec::with_capacity(writes.len());
        for write in writes {
            let relative = relative_target(&write.target)?;
            if planned.iter().any(|(other, ..)| *other == relative) {
                bail!("an act changes {} once", relative.display());
            }
            let target = self.app_root.join(&relative);
            let before = match write.change {
                Change::Tree(_) => tree_digest(&target)?,
                _ => file_digest(&target)?,
            };
            if before != write.replaces {
                bail!(
                    "authority_act_stale: {} changed after the act was worked out",
                    relative.display()
                );
            }
            let change = match write.change {
                Change::Tree(tree) => {
                    let tree = relative_target(&tree)?;
                    if tree.parent() != relative.parent() || tree == relative {
                        bail!(
                            "a directory an act puts in place is built beside {}",
                            relative.display()
                        );
                    }
                    Change::Tree(tree)
                }
                other => other,
            };
            // The digest the target holds once the change is published.
            let after = match &change {
                Change::Put(bytes) => Some(lillux::cas::sha256_hex(bytes)),
                Change::Remove => None,
                Change::Tree(tree) => Some(
                    tree_digest(&self.app_root.join(tree))?
                        .context("the built directory exists")?,
                ),
            };
            planned.push((relative, before, after, change));
        }
        let (before, after) = planned
            .last()
            .map_or((None, None), |(_, before, after, _)| {
                (before.clone(), after.clone())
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
                self.first_window(),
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
                    .map(|(relative, before, after, change)| {
                        let mut change_json = serde_json::json!({
                            "file": relative.to_string_lossy(),
                            "change": change.name(),
                            "before": before,
                            "after": after,
                        });
                        if let Change::Tree(tree) = change {
                            change_json["tree"] =
                                Value::String(tree.to_string_lossy().into_owned());
                            // Each file the directory holds once published,
                            // so a head can state a directory file by file.
                            let members = tree_members(&self.app_root.join(tree))?
                                .context("the built directory exists")?;
                            change_json["members"] = serde_json::to_value(members)?;
                        }
                        Ok(change_json)
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
        );
        refuse_role_directory_trees(&planned)?;
        let seq = log.entries().last().map_or(0, |entry| entry.envelope.seq) + 1;
        let staging = recover::staging_dir(self.app_root, seq);
        let staged = (|| {
            std::fs::create_dir_all(&staging)
                .with_context(|| format!("create {}", staging.display()))?;
            for (n, (_, _, _, change)) in planned.iter().enumerate() {
                let staged = staging.join(n.to_string());
                match change {
                    Change::Put(bytes) => write_synced(&staged, bytes)?,
                    Change::Remove => write_synced(&staged, &[])?,
                    Change::Tree(tree) => {
                        let tree = self.app_root.join(tree);
                        lillux::sync_tree_durable(&tree)
                            .with_context(|| format!("sync {}", tree.display()))?;
                        write_synced(&staged, &[])?;
                    }
                }
            }
            recover::sync_dir(&staging)
        })();
        let staged_ok = staged.is_ok();
        let appended = staged.and_then(|()| {
            log.append(
                self.held,
                self.node_key,
                self.first_window(),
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
        let envelope = match (staged_ok, appended) {
            (_, Ok(envelope)) => envelope,
            (false, Err(error)) => {
                // Nothing was appended: the partial staging is dropped.
                let _ = std::fs::remove_dir_all(&staging);
                return Err(error);
            }
            // The entry may be durable though the head was not written: the
            // staging stays for recover, which publishes it if the entry is
            // there and drops it if not.
            (true, Err(error)) => return Err(error),
        };
        for (n, (relative, _, _, change)) in planned.iter().enumerate() {
            let staged = staging.join(n.to_string());
            let target = self.app_root.join(relative);
            match change {
                Change::Put(_) => recover::publish(&staged, &target)?,
                Change::Remove => recover::unpublish(&staged, &target)?,
                Change::Tree(tree) => {
                    recover::exchange(&self.app_root.join(tree), &target)?;
                    std::fs::remove_file(&staged)?;
                }
            }
        }
        recover::finish(self.app_root, &staging)?;
        Ok(envelope)
    }

    /// The node's genesis entries, `bodies` in order. Admitted only before
    /// the node's first run completes, into an empty log, the start of these
    /// same entries that a crashed first run left, or all of them followed by
    /// the acts the same run applied after them (a bundle's admission); it
    /// appends what is missing and nothing when none is.
    pub fn genesis(&self, bodies: Vec<Body>) -> Result<(), ActRefusal> {
        let _held = act_lock::take(self.app_root).map_err(ActRefusal::Failed)?;
        if init_completion_path(self.app_root).exists() {
            return Err(ActRefusal::Genesis(
                "this node's first run has completed; genesis is written once".to_owned(),
            ));
        }
        let mut log = self.open_settled()?;
        let held = log.entries().len();
        let is_prefix = log.entries().iter().zip(&bodies).all(|(entry, want)| {
            entry.envelope.kind == GENESIS_GRANT_KIND
                && entry.body.as_ref().is_some_and(|body| {
                    body.subject == want.subject && body.act == want.act && body.after == want.after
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
                self.first_window(),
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
        let retention = self.retention.context(
            "authority_log_retention_unknown: trimming the authority log waits for a node \
             policy generation that loads",
        )?;
        let _held = act_lock::take(self.app_root)?;
        let mut log = self.open_settled()?;
        log.trim(self.held, self.node_key, node, *retention, self.now)
    }

    /// Finish or discard what a crash left between an act's steps.
    pub fn recover(&self) -> Result<RecoverReport> {
        let _held = act_lock::take(self.app_root)?;
        let log = self.open_log()?;
        recover::recover(self.app_root, &log)
    }
}

/// A role file is put or removed one file at a time, so the head can state
/// the roles from the entry's own `files`; the directory is never built and
/// exchanged as a tree.
#[allow(clippy::type_complexity)]
fn refuse_role_directory_trees(
    planned: &[(PathBuf, Option<String>, Option<String>, Change)],
) -> Result<()> {
    let roles_dir = Path::new(crate::authority_log::node_roles::NODE_ROLES_DIR);
    for (relative, _, _, change) in planned {
        if relative == roles_dir
            || (relative.parent() == Some(roles_dir) && matches!(change, Change::Tree(_)))
        {
            bail!("the node-space role directory is changed one file at a time");
        }
    }
    Ok(())
}

/// Whether a crash left an act staged on this node, for [`Applier::recover`].
pub fn has_staged_acts(app_root: &Path) -> Result<bool> {
    let dir = recover::pending_dir(app_root);
    match std::fs::read_dir(&dir) {
        Ok(mut read) => Ok(read.next().is_some()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("read {}", dir.display())),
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

/// The digest of a flat directory: of each entry's name with the digest of
/// its bytes, in name order; none when it does not exist. A directory an
/// act puts in place is flat by design, so an entry that is not a regular
/// file is refused (`authority_act_tree_not_flat`) rather than named
/// without its content.
pub fn tree_digest(path: &Path) -> Result<Option<String>> {
    Ok(tree_members(path)?.map(|members| {
        let mut lines: Vec<String> = members
            .iter()
            .map(|(name, digest)| format!("file:{name}:{digest}"))
            .collect();
        // The order of the whole lines, which is not always the names' order.
        lines.sort();
        lillux::cas::sha256_hex(lines.join("\n").as_bytes())
    }))
}

/// Each file of a flat directory by name, with the digest of its bytes;
/// none when it does not exist. An entry that is not a regular file is
/// refused as [`tree_digest`] refuses it.
pub fn tree_members(path: &Path) -> Result<Option<std::collections::BTreeMap<String, String>>> {
    let read = match std::fs::read_dir(path) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let mut members = std::collections::BTreeMap::new();
    for item in read {
        let item = item?;
        let name = item.file_name().to_string_lossy().into_owned();
        if !item.file_type()?.is_file() {
            bail!(
                "authority_act_tree_not_flat: {} holds {name}, which is not a regular file",
                path.display()
            );
        }
        let digest = file_digest(&item.path())?.unwrap_or_default();
        members.insert(name, digest);
    }
    Ok(Some(members))
}

/// The digest of a file's bytes, or none when it does not exist.
pub fn file_digest(path: &Path) -> Result<Option<String>> {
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
