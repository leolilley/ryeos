//! `ryeos node credentials rotate`: one resumable rotation of every
//! credential a stopped node can rotate, in a fixed order:
//!
//! 1. the vault keypair, with the sealed store re-sealed under it;
//! 2. the operator key, which re-issues the operator's grant and records the
//!    succession;
//! 3. the authoring key, which records the succession and keeps its scope.
//!
//! Each step is atomic on its own (the vault's rewrap journal, the signer
//! registry's succession event). This module adds one composite journal
//! (`<state>/node/rotate/journal.json`) recording the steps done, and the key
//! each step is replacing before it starts, so a rerun after an interruption
//! resumes after the last finished step and never rotates a finished step
//! twice. The daemon refuses to start while the journal is there. The last
//! step writes one node-signed receipt listing what was rotated.
//!
//! The node key is not rotated here: it signs every grant, and re-issuing them
//! under a new node key is a separate change.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::Signer;
use ryeos_node_runtime::identity::NodeIdentity;
use serde::{Deserialize, Serialize};

use crate::offline_operation::contract::{canonical_bytes, decode_signature, encode_signature};

pub const RECEIPT_SCHEMA: &str = "ryeos/node-credential-rotate-receipt/v1";
const JOURNAL_SCHEMA: &str = "ryeos/node-credential-rotate-journal/v1";
const ROTATE_DIR: &str = "node/rotate";
const JOURNAL_FILE: &str = "journal.json";
const RECEIPT_FILE: &str = "receipt.json";
const MAX_RECORD_BYTES: u64 = 1024 * 1024;

/// What a rotation receipt says it did not do.
pub const STATED_LIMITS: &[&str] =
    &["the node key is not rotated, and the grants it signed are not re-issued"];

/// One step of the composite rotation, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotateStep {
    Vault,
    Operator,
    Authoring,
}

impl RotateStep {
    pub const ALL: [RotateStep; 3] = [
        RotateStep::Vault,
        RotateStep::Operator,
        RotateStep::Authoring,
    ];

    pub fn name(self) -> &'static str {
        match self {
            RotateStep::Vault => "vault",
            RotateStep::Operator => "operator",
            RotateStep::Authoring => "authoring",
        }
    }
}

/// A finished step: the key it replaced and the key now in place, or why it
/// was skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRecord {
    pub step: RotateStep,
    pub old_fingerprint: Option<String>,
    pub new_fingerprint: Option<String>,
    pub skipped: Option<String>,
}

/// The step started and not yet recorded done, with the key it is replacing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingStep {
    step: RotateStep,
    old_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateJournal {
    schema: String,
    node_fingerprint: String,
    started_at: String,
    done: Vec<StepRecord>,
    pending: Option<PendingStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateReceiptBody {
    pub schema: String,
    pub node_fingerprint: String,
    pub started_at: String,
    pub finished_at: String,
    pub steps: Vec<StepRecord>,
    pub stated_limits: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRotateReceipt {
    pub body: RotateReceiptBody,
    pub signature: String,
}

impl SignedRotateReceipt {
    fn sign(body: RotateReceiptBody, node: &NodeIdentity) -> Result<Self> {
        let signature = node.signing_key().sign(&canonical_bytes(&body)?);
        Ok(Self {
            body,
            signature: encode_signature(&signature),
        })
    }

    pub fn verify(&self, key: &lillux::crypto::VerifyingKey) -> Result<()> {
        lillux::crypto::verify_ed25519(
            key,
            &canonical_bytes(&self.body)?,
            &decode_signature(&self.signature)?,
        )
        .context("rotate_receipt_invalid: the rotation receipt's signature does not verify")
    }
}

/// The rotation itself, one key at a time. The command supplies the real
/// steps (the vault rewrap and the offline key rotations); this module owns
/// only their order and the journal.
pub trait RotateSteps {
    /// The fingerprint of the key the node holds for `step`, or `None` when it
    /// holds none (the step is then skipped).
    fn current(&mut self, step: RotateStep) -> Result<Option<String>>;
    /// Finish a step an interrupted run applied but left uninstalled (the
    /// operator's staged key). Called before a pending step is judged.
    fn finish_applied(&mut self, step: RotateStep) -> Result<()>;
    /// Rotate the key for `step`; returns the new key's fingerprint.
    fn rotate(&mut self, step: RotateStep) -> Result<String>;
}

fn rotate_dir(app_root: &Path) -> PathBuf {
    app_root.join(ryeos_engine::AI_DIR).join(ROTATE_DIR)
}

/// Where a node's last rotation receipt lives.
pub fn receipt_path(app_root: &Path) -> PathBuf {
    rotate_dir(app_root).join(RECEIPT_FILE)
}

fn journal_path(app_root: &Path) -> PathBuf {
    rotate_dir(app_root).join(JOURNAL_FILE)
}

fn read_record<T: for<'de> Deserialize<'de>>(path: &Path, what: &str) -> Result<Option<T>> {
    let Some(bytes) = lillux::read_optional_regular_file_bounded_no_follow(path, MAX_RECORD_BYTES)
        .with_context(|| format!("read the {what} {}", path.display()))?
    else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
        format!("the {what} {} does not parse", path.display())
    })?))
}

fn write_record<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().context("a rotation record has no parent")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create the rotation directory {}", parent.display()))?;
    crate::signed_chain::write_private(path, &serde_json::to_vec_pretty(value)?)
}

/// Refuse while a rotation is unfinished: the daemon's start calls this
/// before it reads node state.
pub fn require_no_unfinished_rotate(app_root: &Path) -> Result<()> {
    let path = journal_path(app_root);
    let journal: Option<RotateJournal> = read_record(&path, "rotation journal")
        .context("rotate_unfinished: an unreadable rotation journal is not absence")?;
    if let Some(journal) = journal {
        let done: Vec<&str> = journal
            .done
            .iter()
            .map(|record| record.step.name())
            .collect();
        bail!(
            "rotate_unfinished: a credential rotation started at {} has not finished (done: {}); \
             run `ryeos node credentials rotate` again to finish it ({})",
            journal.started_at,
            if done.is_empty() {
                "none".to_owned()
            } else {
                done.join(", ")
            },
            path.display()
        );
    }
    Ok(())
}

/// The last rotation's receipt, verified with the node's key, if there is one.
pub fn read_receipt(
    app_root: &Path,
    node_key: &lillux::crypto::VerifyingKey,
) -> Result<Option<SignedRotateReceipt>> {
    let receipt: Option<SignedRotateReceipt> =
        read_record(&receipt_path(app_root), "rotation receipt")?;
    if let Some(receipt) = &receipt {
        receipt.verify(node_key)?;
    }
    Ok(receipt)
}

/// Run every step not yet done, in order, under the composite journal, then
/// write the node-signed receipt and remove the journal. The caller holds the
/// stopped node. A rerun after any interruption resumes.
pub fn rotate(
    app_root: &Path,
    node: &NodeIdentity,
    steps: &mut dyn RotateSteps,
) -> Result<SignedRotateReceipt> {
    let path = journal_path(app_root);
    let mut journal = match read_record::<RotateJournal>(&path, "rotation journal")? {
        Some(journal) => {
            ensure!(
                journal.schema == JOURNAL_SCHEMA,
                "rotate_journal_invalid: the rotation journal {} has schema {}, not {JOURNAL_SCHEMA}",
                path.display(),
                journal.schema
            );
            ensure!(
                journal.node_fingerprint == node.fingerprint(),
                "rotate_journal_invalid: the rotation journal {} is for node fp:{}, this node is fp:{}",
                path.display(),
                journal.node_fingerprint,
                node.fingerprint()
            );
            journal
        }
        None => {
            let journal = RotateJournal {
                schema: JOURNAL_SCHEMA.to_owned(),
                node_fingerprint: node.fingerprint().to_owned(),
                started_at: lillux::time::iso8601_now(),
                done: Vec::new(),
                pending: None,
            };
            write_record(&path, &journal)?;
            journal
        }
    };
    for step in RotateStep::ALL {
        if journal.done.iter().any(|record| record.step == step) {
            continue;
        }
        let record = run_step(app_root, &mut journal, step, steps)
            .with_context(|| format!("rotate the {} key", step.name()))?;
        journal.done.push(record);
        journal.pending = None;
        write_record(&path, &journal)?;
        #[cfg(test)]
        if STOP_AFTER.with(|stop| stop.get()) == Some(step) {
            bail!("test stop after the {} step", step.name());
        }
    }
    let receipt = SignedRotateReceipt::sign(
        RotateReceiptBody {
            schema: RECEIPT_SCHEMA.to_owned(),
            node_fingerprint: journal.node_fingerprint.clone(),
            started_at: journal.started_at.clone(),
            finished_at: lillux::time::iso8601_now(),
            steps: journal.done.clone(),
            stated_limits: STATED_LIMITS
                .iter()
                .map(|limit| (*limit).to_owned())
                .collect(),
        },
        node,
    )?;
    write_record(&receipt_path(app_root), &receipt)?;
    lillux::remove_file_durable(&path)
        .with_context(|| format!("remove the rotation journal {}", path.display()))?;
    Ok(receipt)
}

fn run_step(
    app_root: &Path,
    journal: &mut RotateJournal,
    step: RotateStep,
    steps: &mut dyn RotateSteps,
) -> Result<StepRecord> {
    let done = |old: String, new: String| StepRecord {
        step,
        old_fingerprint: Some(old),
        new_fingerprint: Some(new),
        skipped: None,
    };
    let pending = journal
        .pending
        .as_ref()
        .filter(|pending| pending.step == step)
        .map(|pending| pending.old_fingerprint.clone());
    if let Some(old) = pending {
        // An earlier run started this step. If the key is no longer the one it
        // was replacing, the step finished and only its record is missing.
        steps.finish_applied(step)?;
        match steps.current(step)? {
            Some(current) if current != old => return Ok(done(old, current)),
            Some(_) => {}
            None => bail!(
                "rotate_key_missing: the {} key this rotation was replacing (fp:{old}) is gone \
                 and no new key replaced it",
                step.name()
            ),
        }
        let new = steps.rotate(step)?;
        return Ok(done(old, new));
    }
    let Some(old) = steps.current(step)? else {
        return Ok(StepRecord {
            step,
            old_fingerprint: None,
            new_fingerprint: None,
            skipped: Some(format!("this node holds no {} key", step.name())),
        });
    };
    journal.pending = Some(PendingStep {
        step,
        old_fingerprint: old.clone(),
    });
    write_record(&journal_path(app_root), journal)?;
    let new = steps.rotate(step)?;
    Ok(done(old, new))
}

#[cfg(test)]
thread_local! {
    static STOP_AFTER: std::cell::Cell<Option<RotateStep>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[path = "credential_rotate_tests.rs"]
mod tests;
