//! The per-registry high-water of the index a node has seen.
//!
//! `<app_root>/.ryeos/state/registry-index/<name>.json` holds
//! `{sequence, entries_digest}` of the highest index this node accepted from
//! the registry. A lower sequence is a replay; the same sequence with other
//! entries is a fork; both are refused and write nothing. Reading, comparing
//! and writing happen in one critical section per registry.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use super::{RegistryError, validate_registry_name};

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const MAX_HIGH_WATER_BYTES: u64 = 4096;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HighWater {
    sequence: u64,
    entries_digest: String,
}

/// What admitting an index did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The index is the one already seen; nothing was written.
    Unchanged,
    /// The index is newer (or the first); the high-water now names it.
    Advanced,
}

fn high_water_dir(app_root: &Path) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .state()
        .join("registry-index")
}

/// Path of one registry's high-water file. The name is checked first.
pub fn high_water_path(app_root: &Path, name: &str) -> Result<PathBuf, RegistryError> {
    validate_registry_name(name)?;
    Ok(high_water_dir(app_root).join(format!("{name}.json")))
}

fn guard_for(path: &Path) -> Arc<Mutex<()>> {
    static GUARDS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    GUARDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .entry(path.to_path_buf())
        .or_default()
        .clone()
}

/// Read the registry's high-water under its lock. A present file that cannot
/// be read is refused and never reset.
fn read_seen(path: &Path) -> Result<Option<HighWater>, RegistryError> {
    let unreadable = |reason: String| RegistryError::HighWaterUnreadable {
        path: path.to_path_buf(),
        reason,
    };
    match lillux::read_optional_regular_file_bounded_no_follow(path, MAX_HIGH_WATER_BYTES)
        .map_err(|error| unreadable(format!("{error:#}")))?
    {
        Some(bytes) => {
            let seen: HighWater = serde_json::from_slice(&bytes)
                .map_err(|error| unreadable(format!("not a high-water record: {error}")))?;
            if !lillux::valid_hash(&seen.entries_digest) {
                return Err(unreadable(
                    "entries_digest is not a SHA-256 digest".to_owned(),
                ));
            }
            Ok(Some(seen))
        }
        None => Ok(None),
    }
}

/// The one comparison of an index with the high-water: a lower sequence is a
/// rollback, the same sequence with another digest is equivocation, the same
/// sequence and digest is unchanged, anything newer (or a first sight) is an
/// advance. Admitting writes after it; checking does not.
fn judge_against(
    seen: Option<&HighWater>,
    name: &str,
    sequence: u64,
    entries_digest: &str,
) -> Result<Admission, RegistryError> {
    let Some(seen) = seen else {
        return Ok(Admission::Advanced);
    };
    if sequence < seen.sequence {
        return Err(RegistryError::IndexRollback {
            name: name.to_owned(),
            served: sequence,
            seen: seen.sequence,
        });
    }
    if sequence == seen.sequence {
        if entries_digest == seen.entries_digest {
            return Ok(Admission::Unchanged);
        }
        return Err(RegistryError::IndexEquivocation {
            name: name.to_owned(),
            sequence,
            seen_digest: seen.entries_digest.clone(),
            served_digest: entries_digest.to_owned(),
        });
    }
    Ok(Admission::Advanced)
}

/// What admitting an index would do, judged by the same comparison as
/// [`admit_index`], with nothing written: `Advanced` says the index is newer
/// than (or the first of) what this node has seen, and the high-water is
/// unchanged. The same refusals as admitting.
pub fn check_index(
    app_root: &Path,
    name: &str,
    sequence: u64,
    entries_digest: &str,
) -> Result<Admission, RegistryError> {
    let path = high_water_path(app_root, name)?;
    let guard = guard_for(&path);
    let _held = guard.lock().unwrap_or_else(|p| p.into_inner());
    judge_against(read_seen(&path)?.as_ref(), name, sequence, entries_digest)
}

/// Compare an index's `sequence` and `entries_digest` with the registry's
/// high-water and advance it. `.ryeos/state` must already exist.
///
/// Lower sequence: `index_rollback_refused`. The same sequence with another
/// digest: `index_equivocation_refused`. The same sequence and digest:
/// accepted, nothing written. Higher, or no high-water yet: written, then
/// accepted. A present file that cannot be read is refused and never reset.
pub fn admit_index(
    app_root: &Path,
    name: &str,
    sequence: u64,
    entries_digest: &str,
) -> Result<Admission, RegistryError> {
    let path = high_water_path(app_root, name)?;
    let guard = guard_for(&path);
    let _held = guard.lock().unwrap_or_else(|p| p.into_inner());
    if judge_against(read_seen(&path)?.as_ref(), name, sequence, entries_digest)?
        == Admission::Unchanged
    {
        return Ok(Admission::Unchanged);
    }
    let record = HighWater {
        sequence,
        entries_digest: entries_digest.to_owned(),
    };
    let text = serde_json::to_vec(&record)
        .map_err(|error| RegistryError::HighWaterWriteFailed(format!("encode: {error}")))?;
    lillux::create_dir_exact_mode(&high_water_dir(app_root), DIR_MODE)
        .map_err(|error| RegistryError::HighWaterWriteFailed(format!("{error:#}")))?;
    lillux::atomic_write_with_mode(&path, &text, FILE_MODE).map_err(|error| {
        RegistryError::HighWaterWriteFailed(format!("write {}: {error}", path.display()))
    })?;
    Ok(Admission::Advanced)
}
