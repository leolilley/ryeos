//! What a person's own bundle may carry.
//!
//! A person's own bundles are added to that person's runs only, as bundle
//! roots a run resolves items from. Nothing the node builds at boot or runs
//! inside its own process reads them, so an own-space install may hold only
//! the kinds a run resolves from a bundle, and nothing under the node's own
//! space. Both are read from the kind registry the node built: a kind is
//! refused when a boot registry builder claimed it or its signed execution
//! contract ends in the node's process, and the node's own space is the
//! directory of the `node` kind.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use ryeos_engine::kind_registry::KindRegistry;

/// The refusal code for an item an own-space install may not carry.
pub const OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED: &str = "own_bundle_item_not_run_resolved";

/// The refusal code when the kind registry's boot claims are not sealed: a
/// registry no node build finished cannot say which kinds a run resolves.
pub const OWN_BUNDLE_CLAIMS_UNSEALED: &str = "own_bundle_claims_unsealed";

/// The kind a refusal names for an item under the node's own space.
const NODE_SPACE_KIND: &str = "node";

/// Files under `directory`, recursively, skipping directories whose basename
/// the kind declares as auxiliary.
fn item_files(directory: &Path, excluded: &[String], found: &mut Vec<PathBuf>) -> Result<()> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", directory.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("read {}", directory.display()))?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            let basename = entry.file_name();
            if !excluded
                .iter()
                .any(|name| basename.to_str() == Some(name.as_str()))
            {
                item_files(&path, excluded, found)?;
            }
        } else {
            found.push(path);
        }
    }
    Ok(())
}

/// Refuse a staged bundle that carries an item a run does not resolve from a
/// bundle, naming the first such item and its kind. `candidate` is the
/// bundle's root; `kinds` is the registry the node's boot builders walked.
pub fn refuse_items_a_run_does_not_resolve(candidate: &Path, kinds: &KindRegistry) -> Result<()> {
    if !kinds.boot_claims_sealed() {
        return Err(ryeos_app::handler_error::HandlerError::Structured {
            code: OWN_BUNDLE_CLAIMS_UNSEALED.to_owned(),
            status: 500,
            body: serde_json::json!({
                "code": OWN_BUNDLE_CLAIMS_UNSEALED,
                "error": "the kind registry in use has not finished the node's boot build, so it cannot say which kinds a run resolves; nothing is installed",
            }),
        }
        .into());
    }
    let ai_root = candidate.join(ryeos_engine::AI_DIR);
    let mut offending: Vec<(PathBuf, String)> = Vec::new();
    for kind in kinds.kinds() {
        let Some(schema) = kinds.get(kind) else {
            continue;
        };
        let node_space = kind == NODE_SPACE_KIND;
        if !node_space && kinds.kind_is_run_resolved(kind) {
            continue;
        }
        let mut files = Vec::new();
        let excluded: &[String] = if node_space {
            &[]
        } else {
            &schema.excluded_directories
        };
        item_files(&ai_root.join(&schema.directory), excluded, &mut files)?;
        offending.extend(files.into_iter().map(|file| (file, kind.to_owned())));
    }
    offending.sort();
    let Some((file, kind)) = offending.into_iter().next() else {
        return Ok(());
    };
    let item = file
        .strip_prefix(candidate)
        .unwrap_or(&file)
        .to_string_lossy()
        .into_owned();
    Err(ryeos_app::handler_error::HandlerError::Structured {
        code: OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED.to_owned(),
        status: 422,
        body: serde_json::json!({
            "code": OWN_BUNDLE_ITEM_NOT_RUN_RESOLVED,
            "error": "an install into your own space may carry only items a run resolves from a bundle; this item is read by the node itself",
            "item": item,
            "kind": kind,
        }),
    }
    .into())
}
