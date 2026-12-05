//! The upgrade lock: one `ryeos node upgrade --confirm` apply at a time, and
//! no verb that changes a stopped node's files while an apply is between its
//! steps.
//!
//! An apply runs several verbs in a row, and each verb takes the node's state
//! lock only for its own duration. Between two steps the node is half upgraded
//! and the state lock is free, so the apply holds this separate lock for its
//! whole run. The lock is a non-blocking exclusive `flock` on
//! `<app_root>/.ryeos/state/upgrade.lock`, taken through the same exact-file
//! lock the operator state lock uses, so a crashed apply releases it with its
//! process.
//!
//! The flock is the only authority. Beside it the apply keeps a progress
//! record, `upgrade.progress`, holding the apply's pid and the kinds of the
//! steps done so far, rewritten after every step so a refusal can name them.
//! A record whose flock is free is left behind by a crashed apply and means
//! "no apply in progress".
//!
//! The apply's own steps run in the same process, under the lock it holds, and
//! must not be refused by it. A process-global registry of the lock paths this
//! process holds, keyed by process id, tells [`refuse_if_upgrade_in_progress`]
//! so; no file content can claim that exemption.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Refusal code: an upgrade apply holds the node.
pub const CODE_UPGRADE_IN_PROGRESS: &str = "upgrade_in_progress";

/// An upgrade apply by another process holds the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeInProgress {
    /// The holder's pid, or `unknown` when neither the kernel nor the progress
    /// record names it.
    pub pid: String,
    /// Kinds of the steps the holder has finished, in order.
    pub steps_done: Vec<String>,
}

impl UpgradeInProgress {
    pub const CODE: &'static str = CODE_UPGRADE_IN_PROGRESS;

    pub fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The steps done, as one phrase.
    pub fn steps_text(&self) -> String {
        if self.steps_done.is_empty() {
            "none yet".to_owned()
        } else {
            self.steps_done.join(", ")
        }
    }
}

impl std::fmt::Display for UpgradeInProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: `ryeos node upgrade --confirm` is applying an upgrade to this node (pid {}; steps done: {}); \
             wait for it to finish, then run the command again",
            Self::CODE,
            self.pid,
            self.steps_text()
        )
    }
}

impl std::error::Error for UpgradeInProgress {}

#[derive(Debug, Serialize, Deserialize)]
struct ProgressRecord {
    pid: u32,
    steps_done: Vec<String>,
}

/// Lock paths this process holds, with the process id that took them, so a
/// forked copy of this registry never exempts the child.
static HELD_BY_THIS_PROCESS: Mutex<Vec<(PathBuf, u32)>> = Mutex::new(Vec::new());

fn held_registry() -> std::sync::MutexGuard<'static, Vec<(PathBuf, u32)>> {
    HELD_BY_THIS_PROCESS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The path the registry keys a lock by: the resolved path when the file
/// exists, so two spellings of one app root agree.
fn registry_key(lock_path: &Path) -> PathBuf {
    std::fs::canonicalize(lock_path).unwrap_or_else(|_| lock_path.to_path_buf())
}

/// `<app_root>/.ryeos/state/upgrade.lock`.
pub fn lock_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("upgrade.lock")
}

/// `<app_root>/.ryeos/state/upgrade.progress`.
pub fn progress_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("upgrade.progress")
}

fn read_progress(progress: &Path) -> Option<ProgressRecord> {
    serde_json::from_slice(&std::fs::read(progress).ok()?).ok()
}

/// RAII guard for the upgrade lock. Dropping it releases the lock and ends the
/// in-process exemption.
pub struct UpgradeLock {
    // Released after `drop` has ended the exemption.
    _lock: lillux::ExactExclusiveFileLock,
    progress: PathBuf,
    key: PathBuf,
    steps_done: Vec<String>,
}

impl std::fmt::Debug for UpgradeLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeLock")
            .field("steps_done", &self.steps_done)
            .finish_non_exhaustive()
    }
}

impl UpgradeLock {
    /// Take the lock without waiting. When another file description holds it
    /// the error is an [`UpgradeInProgress`] naming the holder and the steps it
    /// has done.
    pub fn acquire(app_root: &Path) -> Result<Self> {
        let lock = lock_path(app_root);
        let progress = progress_path(app_root);
        let held = match lillux::ExactExclusiveFileLock::acquire(&lock) {
            Ok(held) => held,
            Err(error) => {
                return Err(match error.downcast_ref::<lillux::ExactLockHeld>() {
                    Some(held) => anyhow::Error::new(in_progress(&progress, &held.holder)),
                    None => error,
                });
            }
        };
        let key = registry_key(&lock);
        let mut guard = Self {
            _lock: held,
            progress,
            key: key.clone(),
            steps_done: Vec::new(),
        };
        guard.write_progress()?;
        held_registry().push((key, std::process::id()));
        Ok(guard)
    }

    /// Record that a step finished; the record is rewritten before this
    /// returns.
    pub fn record_step(&mut self, kind: &str) -> Result<()> {
        self.steps_done.push(kind.to_owned());
        self.write_progress()
    }

    pub fn steps_done(&self) -> &[String] {
        &self.steps_done
    }

    fn write_progress(&self) -> Result<()> {
        let record = ProgressRecord {
            pid: std::process::id(),
            steps_done: self.steps_done.clone(),
        };
        let bytes = serde_json::to_vec(&record).context("serialize the upgrade progress record")?;
        lillux::atomic_write(&self.progress, &bytes)
            .map_err(|error| anyhow::anyhow!("{error}"))
            .with_context(|| format!("write {}", self.progress.display()))
    }
}

impl Drop for UpgradeLock {
    fn drop(&mut self) {
        let pid = std::process::id();
        let mut registry = held_registry();
        if let Some(at) = registry
            .iter()
            .position(|(key, owner)| *owner == pid && *key == self.key)
        {
            registry.swap_remove(at);
        }
    }
}

fn in_progress(progress: &Path, holder: &str) -> UpgradeInProgress {
    let record = read_progress(progress);
    let pid = if holder == "unknown" {
        record
            .as_ref()
            .map_or_else(|| holder.to_owned(), |record| record.pid.to_string())
    } else {
        holder.to_owned()
    };
    UpgradeInProgress {
        pid,
        steps_done: record.map(|record| record.steps_done).unwrap_or_default(),
    }
}

fn this_process_holds(lock: &Path) -> bool {
    let key = registry_key(lock);
    let pid = std::process::id();
    held_registry()
        .iter()
        .any(|(held, owner)| *owner == pid && *held == key)
}

/// Whether another open file description holds the lock now. A missing lock
/// file, or one whose flock is free, is no apply in progress, whatever record
/// a crashed apply left beside it.
fn held_by_other_description(app_root: &Path) -> Result<Option<UpgradeInProgress>> {
    let lock = lock_path(app_root);
    if !lock.exists() {
        return Ok(None);
    }
    match lillux::ExactExclusiveFileLock::acquire_existing_read_only(&lock) {
        // Free: the probe's own flock is released as it drops.
        Ok(_free) => Ok(None),
        Err(error) => match error.downcast_ref::<lillux::ExactLockHeld>() {
            Some(held) => Ok(Some(in_progress(&progress_path(app_root), &held.holder))),
            None => Err(error).context("probe the upgrade lock"),
        },
    }
}

/// The apply another process is running on this node, if any. The process that
/// holds the lock itself is never reported, so the apply's own steps pass.
pub fn upgrade_in_progress_elsewhere(app_root: &Path) -> Result<Option<UpgradeInProgress>> {
    if this_process_holds(&lock_path(app_root)) {
        return Ok(None);
    }
    held_by_other_description(app_root)
}

/// Refuse with a typed [`UpgradeInProgress`] while an apply by another process
/// holds the node. Verbs that change a stopped node's files call this first.
///
/// The probe takes the flock for an instant; an apply that starts in that
/// instant is refused as in progress and is simply run again.
pub fn refuse_if_upgrade_in_progress(app_root: &Path) -> Result<()> {
    match upgrade_in_progress_elsewhere(app_root)? {
        Some(held) => Err(held.into()),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn refused(result: Result<()>) -> UpgradeInProgress {
        result
            .expect_err("the check should refuse")
            .downcast_ref::<UpgradeInProgress>()
            .expect("a typed UpgradeInProgress")
            .clone()
    }

    #[test]
    fn a_second_acquire_is_refused_and_drop_releases() {
        let dir = TempDir::new().unwrap();
        let mut first = UpgradeLock::acquire(dir.path()).unwrap();
        first.record_step("init").unwrap();

        let second = UpgradeLock::acquire(dir.path()).unwrap_err();
        let held = second
            .downcast_ref::<UpgradeInProgress>()
            .expect("a typed UpgradeInProgress");
        assert_eq!(held.code(), CODE_UPGRADE_IN_PROGRESS);
        assert_eq!(held.steps_done, ["init"]);
        assert_eq!(held.pid, std::process::id().to_string());

        drop(first);
        let again = UpgradeLock::acquire(dir.path()).expect("released lock is reacquirable");
        assert!(again.steps_done().is_empty());
    }

    #[test]
    fn progress_is_rewritten_after_each_step() {
        let dir = TempDir::new().unwrap();
        let mut lock = UpgradeLock::acquire(dir.path()).unwrap();
        lock.record_step("init").unwrap();
        lock.record_step("epoch_reset").unwrap();
        let record = read_progress(&progress_path(dir.path())).unwrap();
        assert_eq!(record.pid, std::process::id());
        assert_eq!(record.steps_done, ["init", "epoch_reset"]);
    }

    #[test]
    fn a_stale_record_with_a_free_flock_is_not_in_progress() {
        let dir = TempDir::new().unwrap();
        {
            let mut crashed = UpgradeLock::acquire(dir.path()).unwrap();
            crashed.record_step("init").unwrap();
        }
        assert!(progress_path(dir.path()).exists());
        assert!(held_by_other_description(dir.path()).unwrap().is_none());
        refuse_if_upgrade_in_progress(dir.path()).expect("a stale record never refuses");
    }

    #[test]
    fn no_lock_file_is_not_in_progress() {
        let dir = TempDir::new().unwrap();
        refuse_if_upgrade_in_progress(dir.path()).unwrap();
        assert!(!lock_path(dir.path()).exists());
    }

    #[test]
    fn the_holding_process_is_exempt_but_another_description_is_not() {
        let dir = TempDir::new().unwrap();
        let mut lock = UpgradeLock::acquire(dir.path()).unwrap();
        lock.record_step("init").unwrap();

        refuse_if_upgrade_in_progress(dir.path()).expect("the holder runs its own steps");
        // A probe through another file description sees the lock held.
        let seen = held_by_other_description(dir.path())
            .unwrap()
            .expect("another description is refused");
        assert_eq!(seen.steps_done, ["init"]);

        drop(lock);
        assert!(held_by_other_description(dir.path()).unwrap().is_none());
    }

    #[test]
    fn the_check_refuses_while_another_description_holds_the_lock_and_passes_after() {
        let dir = TempDir::new().unwrap();
        let lock = lock_path(dir.path());
        // A holder this process did not register: another process would look
        // the same to the check.
        let other = lillux::ExactExclusiveFileLock::acquire(&lock).unwrap();
        let record = ProgressRecord {
            pid: std::process::id(),
            steps_done: vec!["init".to_owned(), "epoch_reset".to_owned()],
        };
        std::fs::write(
            progress_path(dir.path()),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        let held = refused(refuse_if_upgrade_in_progress(dir.path()));
        assert_eq!(held.code(), CODE_UPGRADE_IN_PROGRESS);
        assert_eq!(held.steps_done, ["init", "epoch_reset"]);
        assert_eq!(held.pid, std::process::id().to_string());
        assert!(held.to_string().contains("steps done: init, epoch_reset"));

        drop(other);
        refuse_if_upgrade_in_progress(dir.path()).expect("passes once the holder is gone");
    }
}
