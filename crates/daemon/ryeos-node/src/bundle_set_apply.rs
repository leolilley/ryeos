//! Stopped-node composition for exact bundle-set activation.
//!
//! The admission callback is deliberately supplied by the consumer service
//! that resolved and verified the immutable publication objects. Everything
//! after that boundary is owned here: stopped-node exclusion, registry
//! serialization, active-selection CAS, and pinned-public completion checking.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use sha2::{Digest as _, Sha256};

use ryeos_app::bundle_set_transaction::{
    ActiveBundleSelectionStore, BundleSetJournal, StoppedBundleSetApplyAuthority,
    StoppedBundleSetApplyRequest,
};

pub struct StoppedNodeBundleSetAuthority<F> {
    app_root: PathBuf,
    admit: F,
    selections: ActiveBundleSelectionStore,
}

impl<F> StoppedNodeBundleSetAuthority<F> {
    pub fn new(app_root: &Path, admit: F) -> Self {
        Self {
            app_root: app_root.to_owned(),
            admit,
            selections: ActiveBundleSelectionStore::new(app_root),
        }
    }
}

impl<F> StoppedBundleSetApplyAuthority for StoppedNodeBundleSetAuthority<F>
where
    F: Fn(&BundleSetJournal) -> anyhow::Result<()>,
{
    fn admit_complete_set(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        (self.admit)(journal)
    }

    fn stage_active_selection(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        self.selections.stage(journal)
    }

    fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        if app_root != self.app_root {
            bail!("bundle-set authority was composed for a different app root");
        }
        ryeos_app::bundle_set_transaction::CompletionPublisher::publish_completion(
            &crate::init::ChainCompletionPublisher,
            app_root,
            bytes,
        )
    }

    fn verify_new_completion(
        &self,
        app_root: &Path,
        journal: &BundleSetJournal,
    ) -> anyhow::Result<()> {
        if app_root != self.app_root {
            bail!("bundle-set authority was composed for a different app root");
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(
            &ryeos_app::bundle_set_transaction::init_completion_path(app_root),
            256 * 1024,
        )?;
        let digest = format!("{:x}", Sha256::digest(&bytes));
        if digest != journal.new_completion_bytes_hash || digest != journal.new_completion_hash {
            bail!("published init completion differs from the prospective signed document");
        }
        crate::verify_init_completion(app_root)?
            .context("prospective init completion was not present after publication")?;
        Ok(())
    }

    fn commit_active_selection(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        self.selections.commit_new(journal)
    }
}

/// Execute the complete local mutation under both stopped-node and registry
/// exclusion. The caller's admission closure must verify the exact prospective
/// roots recorded by the journal; it cannot authorize any later mutation.
pub fn apply_stopped_bundle_set<F>(
    app_root: &Path,
    request: StoppedBundleSetApplyRequest,
    admit: F,
) -> anyhow::Result<()>
where
    F: Fn(&BundleSetJournal) -> anyhow::Result<()>,
{
    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(app_root),
    )
    .context("bundle-set apply requires the daemon to be stopped")?;
    apply_stopped_bundle_set_under(app_root, &state_lock, request, admit)
}

/// [`apply_stopped_bundle_set`] for a caller that already holds the node's
/// state lock, as the daemon's start does while it applies offline requests.
/// The lock is a parameter, so no caller reaches this without one; it must
/// protect this app root. Every other step runs in the same order as the
/// outer entry: the registry lock, the journal, the admission closure.
pub fn apply_stopped_bundle_set_under<F>(
    app_root: &Path,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    request: StoppedBundleSetApplyRequest,
    admit: F,
) -> anyhow::Result<()>
where
    F: Fn(&BundleSetJournal) -> anyhow::Result<()>,
{
    state_lock
        .ensure_protects_app_root(app_root)
        .context("the held state lock does not protect this app root")?;
    let registry_lock =
        ryeos_node_runtime::registry::BundleRegistryMutationLock::acquire(app_root)?;
    let authority = StoppedNodeBundleSetAuthority::new(app_root, admit);
    ryeos_app::bundle_set_transaction::apply_stopped_bundle_set(
        app_root,
        &registry_lock,
        request,
        &authority,
    )
}

#[cfg(test)]
mod under_lock_tests {
    use super::*;

    fn empty_request() -> StoppedBundleSetApplyRequest {
        StoppedBundleSetApplyRequest {
            transaction_id: "a".repeat(64),
            selection_hash: "b".repeat(64),
            expected_active_selection: None,
            old_completion_hash: "c".repeat(64),
            old_completion_bytes: Vec::new(),
            new_completion_hash: "d".repeat(64),
            new_completion_bytes: Vec::new(),
            old_installed_set_digest: "e".repeat(64),
            new_installed_set_digest: "f".repeat(64),
            old_catalog_high_water: Default::default(),
            new_catalog_high_water: Default::default(),
            catalog_rollback: None,
            actions: Vec::new(),
        }
    }

    /// The inner entry never takes the state lock itself: a lock that does
    /// not protect this app root is refused before any other step, and a held
    /// lock is not asked for a second time (the call would block or refuse).
    #[test]
    fn the_inner_entry_judges_the_lock_it_is_given_and_does_not_take_it_again() {
        let held = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        for root in [held.path(), other.path()] {
            std::fs::create_dir_all(root.join(ryeos_engine::AI_DIR).join("state")).unwrap();
        }
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(held.path()),
        )
        .unwrap();
        let ran = std::cell::Cell::new(false);
        let error = apply_stopped_bundle_set_under(other.path(), &lock, empty_request(), |_| {
            ran.set(true);
            Ok(())
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("does not protect this app root"),
            "{error:#}"
        );
        assert!(!ran.get(), "nothing ran under a lock for another root");

        // Under the right lock the same call reaches the transaction (which
        // refuses this empty request), without acquiring the held lock again.
        let error = apply_stopped_bundle_set_under(held.path(), &lock, empty_request(), |_| Ok(()))
            .unwrap_err();
        assert!(
            !format!("{error:#}").contains("does not protect"),
            "{error:#}"
        );
    }
}
