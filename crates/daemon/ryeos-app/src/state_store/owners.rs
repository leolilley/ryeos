//! Names for the service owners that hold a clone of the live Store.
//!
//! A close needs sole ownership of the Store. When a clone is still held,
//! the refusal says which owners hold one, so an exit that stays held names
//! what holds it. An owner takes a guard before it clones the Store into work
//! the runtime cannot abort (a blocking worker) and keeps the guard for as
//! long as that work holds the clone.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub(super) struct ServiceOwners {
    live: Mutex<BTreeMap<&'static str, usize>>,
}

impl ServiceOwners {
    pub(super) fn register(self: &Arc<Self>, name: &'static str) -> ServiceOwnerGuard {
        *self
            .live
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(name)
            .or_insert(0) += 1;
        ServiceOwnerGuard {
            owners: Arc::clone(self),
            name,
        }
    }

    /// The live names with how many of each, in name order.
    pub(super) fn names(&self) -> Vec<(&'static str, usize)> {
        self.live
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|(name, count)| (*name, *count))
            .collect()
    }

    /// Why a Store with `strong` holders cannot be closed: the named owners,
    /// then how many holders no owner named.
    pub(super) fn refusal(&self, strong: usize) -> String {
        let named = self.names();
        let named_total: usize = named.iter().map(|(_, count)| *count).sum();
        let mut parts: Vec<String> = named
            .iter()
            .map(|(name, count)| format!("{name} x{count}"))
            .collect();
        // The close itself holds one clone.
        let unnamed = strong.saturating_sub(1).saturating_sub(named_total);
        if unnamed > 0 {
            parts.push(format!("{unnamed} unnamed"));
        }
        format!(
            "live Store still has service owners: {}",
            if parts.is_empty() {
                "none named".to_owned()
            } else {
                parts.join(", ")
            }
        )
    }
}

/// Keeps one owner's name in the registry until it is dropped. It does not
/// itself hold the Store; the owner holds the clone and this guard together.
pub struct ServiceOwnerGuard {
    owners: Arc<ServiceOwners>,
    name: &'static str,
}

impl Drop for ServiceOwnerGuard {
    fn drop(&mut self) {
        let mut live = self
            .owners
            .live
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = live.get_mut(self.name) {
            *count -= 1;
            if *count == 0 {
                live.remove(self.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_names_each_live_owner_and_the_unnamed_rest() {
        let owners = Arc::new(ServiceOwners::default());
        let first = owners.register("worker a");
        let _second = owners.register("worker a");
        let _third = owners.register("worker b");
        // Four named holders, the close's own clone and two nobody named.
        assert_eq!(
            owners.refusal(7),
            "live Store still has service owners: worker a x2, worker b x1, 3 unnamed"
        );
        drop(first);
        assert_eq!(
            owners.refusal(4),
            "live Store still has service owners: worker a x1, worker b x1, 1 unnamed"
        );
    }

    #[test]
    fn a_dropped_guard_leaves_no_name() {
        let owners = Arc::new(ServiceOwners::default());
        drop(owners.register("worker"));
        assert!(owners.names().is_empty());
        assert!(owners.refusal(1).ends_with("none named"));
    }
}
