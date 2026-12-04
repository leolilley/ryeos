//! Per-bundle last-used time: when an item the engine resolved from an
//! installed bundle was last launched.
use super::*;
use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace, ResolvedItem};

/// A bundle's stored last-used time is rewritten only when it is at least this
/// old, so a busy bundle costs at most one write per window.
pub const BUNDLE_LAST_USED_COALESCE_SECS: i64 = 3600;

/// The bundle a launched item came from: the verified resolution's own source
/// bundle, present only for an item resolved in bundle space. Never derived
/// from request input.
pub fn launched_item_source_bundle(item: &ResolvedItem) -> Option<&str> {
    source_bundle(&item.source_space, &item.source_root)
}

fn source_bundle<'a>(space: &ItemSpace, root: &'a ItemSourceRoot) -> Option<&'a str> {
    match (space, root) {
        (ItemSpace::Bundle, ItemSourceRoot::Bundle { name }) => Some(name.as_str()),
        _ => None,
    }
}

impl StateStore {
    /// Record, for an admitted launch, that the item's source bundle was used
    /// now. Items outside bundle space record nothing. A write failure is
    /// logged and never fails the launch.
    pub fn record_bundle_launch(&self, item: &ResolvedItem) {
        let Some(bundle) = launched_item_source_bundle(item) else {
            return;
        };
        let now_ms = lillux::time::timestamp_millis();
        if let Err(error) = self.upsert_bundle_last_used_coalesced(
            bundle,
            now_ms,
            BUNDLE_LAST_USED_COALESCE_SECS * 1000,
        ) {
            tracing::warn!(%error, bundle, "bundle last-used write failed; launch unaffected");
        }
    }

    pub fn upsert_bundle_last_used_coalesced(
        &self,
        bundle: &str,
        now_ms: i64,
        window_ms: i64,
    ) -> Result<bool> {
        let g = self.lock()?;
        g.runtime_db
            .upsert_bundle_last_used_coalesced(bundle, now_ms, window_ms)
    }

    pub fn bundle_last_used_all(&self) -> Result<Vec<(String, i64)>> {
        let g = self.lock()?;
        g.runtime_db.bundle_last_used_all()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_store;
    use super::*;

    #[test]
    fn only_a_bundle_space_item_names_a_source_bundle() {
        let bundle = ItemSourceRoot::Bundle {
            name: "core".to_owned(),
        };
        assert_eq!(source_bundle(&ItemSpace::Bundle, &bundle), Some("core"));
        // A project or node item, or one whose root is not a bundle, counts
        // for no bundle even when a ref names one.
        assert_eq!(
            source_bundle(&ItemSpace::Project, &ItemSourceRoot::Project),
            None
        );
        assert_eq!(source_bundle(&ItemSpace::Node, &ItemSourceRoot::Node), None);
        assert_eq!(source_bundle(&ItemSpace::Project, &bundle), None);
        assert_eq!(
            source_bundle(&ItemSpace::Bundle, &ItemSourceRoot::Project),
            None
        );
    }

    #[test]
    fn the_coalesced_write_sets_holds_inside_the_window_and_moves_after_it() {
        let store = test_store();
        let window = BUNDLE_LAST_USED_COALESCE_SECS * 1000;
        assert!(
            store
                .upsert_bundle_last_used_coalesced("core", 1_000, window)
                .unwrap()
        );
        assert_eq!(
            store.bundle_last_used_all().unwrap(),
            vec![("core".to_owned(), 1_000)]
        );
        // Inside the window: no write, stored time unchanged.
        assert!(
            !store
                .upsert_bundle_last_used_coalesced("core", 1_000 + window - 1, window)
                .unwrap()
        );
        assert_eq!(store.bundle_last_used_all().unwrap()[0].1, 1_000);
        // At the window: written.
        assert!(
            store
                .upsert_bundle_last_used_coalesced("core", 1_000 + window, window)
                .unwrap()
        );
        assert_eq!(store.bundle_last_used_all().unwrap()[0].1, 1_000 + window);
        // Another bundle has its own row.
        assert!(
            store
                .upsert_bundle_last_used_coalesced("web", 5, window)
                .unwrap()
        );
        assert_eq!(store.bundle_last_used_all().unwrap().len(), 2);
    }
}
