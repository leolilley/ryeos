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
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};

use anyhow::{Result, bail};

thread_local! {
    static HELD_HERE: RefCell<HashSet<PathBuf>> = RefCell::new(HashSet::new());
}

/// The app roots whose lock some thread holds, and the wake for a thread
/// waiting on one of them.
struct Held {
    roots: Mutex<HashSet<PathBuf>>,
    released: Condvar,
}

fn held() -> &'static Held {
    static HELD: OnceLock<Held> = OnceLock::new();
    HELD.get_or_init(|| Held {
        roots: Mutex::new(HashSet::new()),
        released: Condvar::new(),
    })
}

/// The held set itself. A holder that panicked still dropped its guard, so
/// the set stays true and a poisoned mutex is taken.
fn roots(held: &Held) -> MutexGuard<'_, HashSet<PathBuf>> {
    held.roots
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The held lock; it is let go when dropped.
pub(super) struct ActLockGuard {
    key: PathBuf,
}

impl Drop for ActLockGuard {
    fn drop(&mut self) {
        HELD_HERE.with(|here| here.borrow_mut().remove(&self.key));
        let held = held();
        roots(held).remove(&self.key);
        held.released.notify_all();
    }
}

/// Take the authority-act lock of `app_root`, waiting for another thread's
/// act to finish. A writer that panicked left nothing half-written the next
/// writer cannot settle, so its lock is let go as it unwinds.
pub(super) fn take(app_root: &Path) -> Result<ActLockGuard> {
    // A root that cannot be canonicalized keys by its path as given, so one
    // root under two spellings, one of which fails, would get two locks.
    // Every applier takes its root from the node's config, one spelling.
    let key = std::fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf());
    if HELD_HERE.with(|here| here.borrow().contains(&key)) {
        bail!(
            "authority_act_lock_reentered: this thread already holds the authority-act lock of \
             {}; an act runs inside another act's write",
            app_root.display()
        );
    }
    let held = held();
    let mut roots = roots(held);
    while roots.contains(&key) {
        roots = held
            .released
            .wait(roots)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
    roots.insert(key.clone());
    drop(roots);
    HELD_HERE.with(|here| here.borrow_mut().insert(key.clone()));
    Ok(ActLockGuard { key })
}
