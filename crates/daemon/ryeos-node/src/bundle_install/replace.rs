use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::atomic::{record_abandoning, undo_fault, undo_incomplete_note};

pub fn replace_dir_atomic<F, A>(
    src: &Path,
    target: &Path,
    preserve_runtime_artifacts: bool,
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
    let canonical_target = target
        .canonicalize()
        .with_context(|| format!("canonicalize target path {}", target.display()))?;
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
    let canonical_staging = canonical_parent.join(format!(".{name}.staging"));
    if source == canonical_target
        || source.starts_with(&canonical_target)
        || canonical_target.starts_with(&source)
    {
        bail!(
            "source_path {} must be outside installed bundle target {} when using --replace",
            source.display(),
            canonical_target.display()
        );
    }
    if source == canonical_staging
        || source.starts_with(&canonical_staging)
        || canonical_staging.starts_with(&source)
    {
        bail!(
            "source_path {} must be separate from bundle replacement staging path {}",
            source.display(),
            canonical_staging.display()
        );
    }
    let stale_staging = match fs::symlink_metadata(&staging) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!(
                    "bundle replacement staging path is not a real directory: {}",
                    staging.display()
                );
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error).with_context(|| {
                format!("inspect bundle replacement staging {}", staging.display())
            });
        }
    };

    (|| {
        if stale_staging {
            fs::remove_dir_all(&staging)
                .with_context(|| format!("remove stale staging dir {}", staging.display()))?;
        }
        discard_unadmitted_staging(
            &staging,
            (|| {
                copy_dir_recursive(&source, &staging).with_context(|| {
                    format!(
                        "copy replacement bundle from {} to staging {}",
                        source.display(),
                        staging.display(),
                    )
                })?;
                if preserve_runtime_artifacts {
                    preserve_runtime_artifact_dirs(&canonical_target, &staging)?;
                }
                lillux::sync_tree_durable(&staging)
                    .with_context(|| format!("flush staged bundle {}", staging.display()))?;
                verify_staged(&staging)
            })(),
        )?;
        transaction.begin_present(
            ryeos_app::bundle_transaction::BundleOperation::Replace,
            &staging,
            registration,
        )?;
        if let Err(error) = lillux::atomic_exchange_paths(target, &staging) {
            if error.namespace_committed() {
                tracing::warn!(
                    %error,
                    target = %target.display(),
                    "bundle replacement is visible but its parent durability barrier failed"
                );
            } else {
                return Err(error).with_context(|| {
                    format!(
                        "atomically exchange installed bundle {} with {}",
                        target.display(),
                        staging.display()
                    )
                });
            }
        }
        // The previous generation still stands at the staging path, so a
        // refusal here swaps it back.
        if let Err(refusal) = verify_activated(target) {
            return Err(undo_replace_activation(
                &staging,
                target,
                transaction,
                refusal,
            ));
        }
        transaction.mark_activated()?;
        if let Err(error) = lillux::remove_dir_all_durable(&staging) {
            tracing::warn!(
                path = %staging.display(),
                error = %format!("{error:#}"),
                "bundle replacement committed but previous generation cleanup failed"
            );
        }
        Ok(())
    })()
}

/// Undo a replacement whose exchanged-in tree failed its post-move check: swap
/// the previous generation back, remove the refused one, abandon the journal.
pub fn undo_replace_activation(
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
        match lillux::atomic_exchange_paths(target, staging) {
            Ok(()) => {}
            Err(error) if error.namespace_committed() => {
                tracing::warn!(%error, "refused replacement was swapped back but its durability barrier failed");
            }
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context("swap the previous generation back into place"));
            }
        }
        lillux::remove_dir_all_durable(staging)
            .with_context(|| format!("remove the refused tree {}", staging.display()))?;
        transaction.finish_abandoned()
    })();
    match undone {
        Ok(()) => refusal,
        Err(error) => refusal.context(undo_incomplete_note("replacement", recorded.get(), &error)),
    }
}

/// A staging tree belongs to no bundle transaction until `begin_present`, so
/// when copying, flushing or admitting it fails the tree is removed here: left
/// in the bundle root it is an entry init refuses and nothing would recover.
pub fn discard_unadmitted_staging(staging: &Path, staged: Result<()>) -> Result<()> {
    let Err(error) = staged else {
        return Ok(());
    };
    match fs::remove_dir_all(staging) {
        Ok(()) => Err(error),
        Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(error),
        Err(cleanup) => Err(error.context(format!(
            "the unadmitted staging tree {} could not be removed: {cleanup}",
            staging.display()
        ))),
    }
}

pub fn preserve_runtime_artifact_dirs(existing: &Path, staging: &Path) -> Result<()> {
    for rel in [".ryeos/bin", ".ryeos/objects", ".ryeos/refs"] {
        let from = existing.join(rel);
        if !from.exists() {
            continue;
        }
        let to = staging.join(rel);
        if to.exists() {
            continue;
        }
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create runtime artifact parent {}", parent.display()))?;
        }
        copy_dir_recursive(&from, &to).with_context(|| {
            format!(
                "preserve runtime artifact directory {} -> {}",
                from.display(),
                to.display()
            )
        })?;
    }
    Ok(())
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("failed to create {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("failed to read {}", src.display()))? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_symlink() {
            let link_target = fs::read_link(&from)?;
            lillux::create_tree_symlink(&link_target, &to)?;
        } else {
            fs::copy(&from, &to).with_context(|| {
                format!("failed to copy {} -> {}", from.display(), to.display())
            })?;
        }
    }
    Ok(())
}
