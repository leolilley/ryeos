//! Schedules an install registers. Each is judged by the service handler
//! before the install copies a byte, rendered as the node's signed schedule
//! source, and written by the install's own admission act, beside its record:
//! the bundle's admission and its schedules are published all or none.

use std::path::{Path, PathBuf};

use crate::act_applier::{ActRefusal, FileWrite};

/// The field of a `bundle_install` act listing the schedules it registered.
pub const SCHEDULES_FIELD: &str = "schedules";

/// Where a schedule's signed source lives, relative to the app root.
pub const SCHEDULES_DIR: &str = ".ryeos/node/schedules";

/// One schedule an install registers: its id and the signed source bytes the
/// node writes for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleSource {
    pub id: String,
    pub bytes: Vec<u8>,
}

/// The source file of schedule `id`, relative to the app root.
pub fn schedule_source_relative_path(id: &str) -> PathBuf {
    Path::new(SCHEDULES_DIR).join(format!("{id}.yaml"))
}

/// The writes that publish `schedules`, each replacing what its file holds
/// now, so a file changed since the handler read it refuses the act.
pub(super) fn schedule_writes(
    app_root: &Path,
    schedules: &[ScheduleSource],
) -> Result<Vec<FileWrite>, ActRefusal> {
    schedules
        .iter()
        .map(|schedule| {
            let relative = schedule_source_relative_path(&schedule.id);
            let replaces = match std::fs::read(app_root.join(&relative)) {
                Ok(bytes) => Some(lillux::cas::sha256_hex(&bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(ActRefusal::Failed(anyhow::anyhow!(
                        "read schedule source {}: {error}",
                        relative.display()
                    )));
                }
            };
            Ok(FileWrite::put(relative, schedule.bytes.clone(), replaces))
        })
        .collect()
}

#[cfg(test)]
#[path = "schedules_tests.rs"]
mod tests;
