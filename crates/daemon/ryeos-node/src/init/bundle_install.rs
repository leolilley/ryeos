//! Bundle filesystem installation and atomic replacement mechanics used by init.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

/// Verify that an existing bundle directory has the expected `.ryeos/` structure.
pub(super) fn verify_bundle_structure(target: &Path) -> Result<()> {
    if !target.join(ryeos_engine::AI_DIR).is_dir() {
        bail!(
            "{} exists but is not a Rye bundle — refusing to clobber",
            target.display()
        );
    }
    Ok(())
}

/// Install a bundle tree into the content-addressed store.
///
/// Copies the source to a staging directory beside the store folders, verifies
/// the completed copy, and lets the transaction place it in the folder named
/// by its digest. An install of a new version of an installed bundle is the
/// same operation: the new tree gets its own folder and a new registration,
/// and the old folder stays until it is collected.
///
/// Returns the store folder the registration names.
pub(super) fn install_bundle(
    app_root: &Path,
    name: &str,
    source: &Path,
    operation: ryeos_app::bundle_transaction::BundleOperation,
    transaction: &ryeos_app::bundle_transaction::BundleTransaction,
    registration: serde_json::Value,
    validate_staging: impl FnOnce(&Path) -> Result<()>,
) -> Result<PathBuf> {
    let store = ryeos_node_runtime::bundle_store::store_root(app_root);
    fs::create_dir_all(&store)
        .with_context(|| format!("create bundle store {}", store.display()))?;
    let staging = store.join(format!(".{name}.staging"));
    (|| {
        if staging.exists() {
            fs::remove_dir_all(&staging)
                .with_context(|| format!("remove stale staging {}", staging.display()))?;
        }
        copy_dir_recursive(source, &staging)
            .with_context(|| format!("stage {} at {}", name, staging.display()))?;
        // Re-read the completed copy rather than trusting the earlier source
        // preflight; this catches source changes that raced the copy.
        validate_staging(&staging)?;
        lillux::sync_tree_durable(&staging)
            .with_context(|| format!("flush staged bundle {}", staging.display()))?;
        transaction.begin_present(operation, &staging, registration)?;
        transaction.activate()
    })()
}

/// The registration of an install. Its `path` is set by the transaction to the
/// store folder named by the staged tree's digest.
pub(super) fn bundle_registration_value() -> serde_json::Value {
    serde_json::json!({
        "kind": "node",
        "path": "",
    })
}

/// Recursive directory copy with symlink preservation (Unix only).
pub(crate) fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("create {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("read {}", src.display()))? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_symlink() {
            let link_target = fs::read_link(&from)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link_target, &to)
                .with_context(|| format!("symlink {}", to.display()))?;
            #[cfg(not(unix))]
            {
                let _ = link_target;
                bail!("symlinks unsupported on this platform: {}", from.display());
            }
        } else {
            fs::copy(&from, &to)
                .with_context(|| format!("copy {} -> {}", from.display(), to.display()))?;
            // Preserve the source mtime (best-effort) for fidelity; no
            // verification depends on it.
            if let Ok(modified) = entry.metadata().and_then(|m| m.modified()) {
                let destination = fs::File::options().write(true).open(&to);
                if let Ok(file) = destination {
                    let _ = file.set_modified(modified);
                }
            }
        }
    }
    Ok(())
}
