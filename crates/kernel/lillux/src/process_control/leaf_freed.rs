//! Telling a waiting launch that a delegated leaf was removed.
//!
//! The delegation holds only so many leaves. A launch that found it full can
//! wait for one to be removed; whoever waits subscribes here, and the single
//! place a leaf is removed calls `notify`. Listeners are held weakly, so a
//! subscriber that goes away is dropped from the list without being asked.

use std::sync::{Arc, Mutex, Weak};

type Listener = dyn Fn() + Send + Sync;

static LISTENERS: Mutex<Vec<Weak<Listener>>> = Mutex::new(Vec::new());

/// Call `listener` each time a delegated leaf is removed, for as long as the
/// caller keeps the `Arc` alive. It runs on the removing thread with no lock
/// of this module held, so it must be quick and must not remove a leaf.
pub fn subscribe_leaf_freed(listener: &Arc<Listener>) {
    let mut listeners = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
    listeners.retain(|held| held.strong_count() > 0);
    listeners.push(Arc::downgrade(listener));
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn notify() {
    let live: Vec<Arc<Listener>> = {
        let mut listeners = LISTENERS.lock().unwrap_or_else(|e| e.into_inner());
        listeners.retain(|held| held.strong_count() > 0);
        listeners.iter().filter_map(Weak::upgrade).collect()
    };
    for listener in live {
        listener();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn a_live_subscriber_hears_each_removal_and_a_dropped_one_is_forgotten() {
        let heard = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&heard);
        let listener: Arc<Listener> = Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        subscribe_leaf_freed(&listener);
        let before = heard.load(Ordering::SeqCst);
        notify();
        notify();
        assert_eq!(heard.load(Ordering::SeqCst) - before, 2);
        drop(listener);
        let after = heard.load(Ordering::SeqCst);
        notify();
        assert_eq!(heard.load(Ordering::SeqCst), after);
    }
}
