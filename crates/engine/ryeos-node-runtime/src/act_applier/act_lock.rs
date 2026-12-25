//! The one authority-act lock of an app root in this process.
//!
//! Every write of the authority log, and the judgement of the act that
//! writes it, runs under it, so two acts never take the same log position,
//! and an act's judgement and its write see one state of the grants: a
//! revoke lands wholly before or wholly after. Across processes the state
//! lock already keeps a stopped-node writer out of a running node.
//!
//! The lock blocks, so it is taken on a blocking thread, never on an async
//! worker. A thread that already holds it and asks again is refused with
//! `authority_act_lock_reentered` instead of waiting on itself.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use anyhow::{Result, bail};

thread_local! {
    static HELD_HERE: RefCell<HashSet<PathBuf>> = RefCell::new(HashSet::new());
}

/// The held lock; it is let go when dropped.
pub(super) struct ActLockGuard {
    key: PathBuf,
    _guard: MutexGuard<'static, ()>,
}

impl Drop for ActLockGuard {
    fn drop(&mut self) {
        HELD_HERE.with(|held| held.borrow_mut().remove(&self.key));
    }
}

fn lock_of(key: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // One lock per app root for the process's life: a node has few roots.
    locks
        .entry(key.to_path_buf())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

/// Take the authority-act lock of `app_root`, waiting for another thread's
/// act to finish. A writer that panicked left nothing half-written the next
/// writer cannot settle, so a poisoned lock is taken.
pub(super) fn take(app_root: &Path) -> Result<ActLockGuard> {
    let key = std::fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf());
    if HELD_HERE.with(|held| held.borrow().contains(&key)) {
        bail!(
            "authority_act_lock_reentered: this thread already holds the authority-act lock of \
             {}; an act runs inside another act's write",
            app_root.display()
        );
    }
    let guard = lock_of(&key)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    HELD_HERE.with(|held| held.borrow_mut().insert(key.clone()));
    Ok(ActLockGuard { key, _guard: guard })
}
