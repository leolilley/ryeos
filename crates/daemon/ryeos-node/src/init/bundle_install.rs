//! Bundle filesystem installation and atomic replacement mechanics used by init.

use std::path::Path;

use anyhow::{Result, bail};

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

pub(super) fn bundle_registration_value(path: &Path) -> serde_json::Value {
    serde_json::json!({
        "kind": "node",
        "path": path,
    })
}
