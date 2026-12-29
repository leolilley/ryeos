use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::replace::{copy_dir_recursive, discard_unadmitted_staging};

pub fn install_dir_atomic<F, A>(
    src: &Path,
    target: &Path,
    transaction: &ryeos_app::bundle_transaction::BundleTransaction,
    registration: serde_json::Value,
    verify_staged: F,
    verify_activated: A,
) -> Result<()>
where
    F: FnOnce(&Path) -> Result<()>,
    A: FnOnce(&Path) -> Result<()>,
{
    let source = src
        .canonicalize()
        .with_context(|| format!("canonicalize source path {}", src.display()))?;
    let parent = target
        .parent()
        .context("installed bundle target has no parent")?;
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .context("installed bundle target has no valid directory name")?;
    let staging = parent.join(format!(".{name}.staging"));
    let canonical_parent = parent
        .canonicalize()
        .with_context(|| format!("canonicalize bundle parent {}", parent.display()))?;
    let canonical_target = canonical_parent.join(name);
    let canonical_staging = canonical_parent.join(format!(".{name}.staging"));
    if source == canonical_target
        || source.starts_with(&canonical_target)
        || canonical_target.starts_with(&source)
    {
        bail!(
            "source_path {} must be outside installed bundle target {}",
            source.display(),
            canonical_target.display()
        );
    }
    if source == canonical_staging
        || source.starts_with(&canonical_staging)
        || canonical_staging.starts_with(&source)
    {
        bail!(
            "source_path {} must be separate from bundle install staging path {}",
            source.display(),
            canonical_staging.display()
        );
    }
    let stale_staging = match fs::symlink_metadata(&staging) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!(
                    "bundle install staging path is not a real directory: {}",
                    staging.display()
                );
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect bundle install staging {}", staging.display()));
        }
    };
    (|| {
        match fs::symlink_metadata(target) {
            Ok(_) => {
                bail!(
                    "bundle target appeared during install: {}",
                    target.display()
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect bundle target {}", target.display()));
            }
        }
        if stale_staging {
            fs::remove_dir_all(&staging)
                .with_context(|| format!("remove stale staging dir {}", staging.display()))?;
        }
        discard_unadmitted_staging(
            &staging,
            (|| {
                copy_dir_recursive(&source, &staging).with_context(|| {
                    format!(
                        "copy bundle from {} to staging {}",
                        source.display(),
                        staging.display()
                    )
                })?;
                lillux::sync_tree_durable(&staging)
                    .with_context(|| format!("flush staged bundle {}", staging.display()))?;
                verify_staged(&staging)
            })(),
        )?;
        transaction.begin_present(
            ryeos_app::bundle_transaction::BundleOperation::Install,
            &staging,
            registration,
        )?;
        if let Err(error) = lillux::rename_path_durable(&staging, target) {
            if error.namespace_committed() {
                tracing::warn!(
                    %error,
                    target = %target.display(),
                    "bundle install is visible but its parent durability barrier failed"
                );
            } else {
                return Err(error).with_context(|| {
                    format!(
                        "activate staged bundle {} at {}",
                        staging.display(),
                        target.display()
                    )
                });
            }
        }
        // The tree is in place but not yet journaled as activated and not
        // registered: a refusal here puts it back.
        if let Err(refusal) = verify_activated(target) {
            return Err(undo_install_activation(
                &staging,
                target,
                transaction,
                refusal,
            ));
        }
        transaction.mark_activated()
    })()
}

// Test-only fault: make the step that moves a refused tree back fail, as a
// disk fault would.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    pub static UNDO_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub static MARK_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Record that an undo is starting. Test-only fault: fail the record, as a disk
/// fault would, so the journal stays prepared.
pub fn record_abandoning(
    transaction: &ryeos_app::bundle_transaction::BundleTransaction,
) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    {
        if MARK_FAULT.with(std::cell::Cell::get) {
            anyhow::bail!("injected mark fault");
        }
    }
    transaction.mark_abandoning()
}

/// What the refusal says when the undo did not finish. When the abandoning
/// record was written, reconciliation finishes the undo; when it was not, the
/// journal is still prepared and says nothing about an undo.
pub fn undo_incomplete_note(what: &str, recorded: bool, error: &anyhow::Error) -> String {
    if recorded {
        format!(
            "the refused {what} could not be fully undone; its journal records the undo and reconciliation finishes it without installing: {error:#}"
        )
    } else {
        format!(
            "the refused {what} could not be undone and the undo could not be recorded; its journal is still prepared, and reconciliation at the next start decides from the tree on disk: a changed tree is removed, an unchanged one is completed: {error:#}"
        )
    }
}

pub fn undo_fault() -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    {
        if UNDO_FAULT.with(std::cell::Cell::get) {
            anyhow::bail!("injected undo fault");
        }
    }
    Ok(())
}

/// Undo an install whose moved tree failed its post-move check. The journal is
/// first recorded as abandoning, so that whatever happens next the node can
/// only finish the undo, never the install; then the tree is moved back to its
/// staging path and removed, and the journal is removed. Nothing was
/// registered, so no registration is touched. A failure after the first step
/// leaves the abandoning journal, which the next reconciliation completes by
/// removing the refused tree: the node boots without the bundle.
pub fn undo_install_activation(
    staging: &Path,
    target: &Path,
    transaction: &ryeos_app::bundle_transaction::BundleTransaction,
    refusal: anyhow::Error,
) -> anyhow::Error {
    let recorded = std::cell::Cell::new(false);
    let undone = (|| -> Result<()> {
        record_abandoning(transaction)?;
        recorded.set(true);
        undo_fault()?;
        match lillux::rename_path_durable(target, staging) {
            Ok(()) => {}
            Err(error) if error.namespace_committed() => {
                tracing::warn!(%error, "refused install was moved back but its durability barrier failed");
            }
            Err(error) => {
                // It could not be moved back; remove it where it stands.
                lillux::remove_dir_all_durable(target).with_context(|| {
                    format!("move the refused tree back ({error}) and remove it in place")
                })?;
            }
        }
        lillux::remove_dir_all_durable(staging)
            .with_context(|| format!("remove the refused tree {}", staging.display()))?;
        transaction.finish_abandoned()
    })();

    match undone {
        Ok(()) => refusal,
        Err(error) => refusal.context(undo_incomplete_note("install", recorded.get(), &error)),
    }
}
