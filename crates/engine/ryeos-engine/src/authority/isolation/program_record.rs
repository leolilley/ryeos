//! The record of the programs a node has launched, and the check a launch
//! makes against it.
//!
//! A launch that runs a program with no admitted content identity hashes the
//! bytes it is about to run and asks this record about its path. The first
//! launch of a path records the digest it just hashed: nobody admits a
//! program before it runs, so that first launch is trusted as it stands and
//! the check protects every later one. A later launch whose bytes differ is
//! decided by the signed `on_program_change` of the node's host class: refuse
//! it, or record the new digest and run it.
//!
//! The record itself lives in the daemon's runtime store, behind
//! [`ProgramRecord`]. An unavailable store is a typed failure, never "no
//! record": a read that fails stops the launch with the store's own cause.

use std::fmt;
use std::path::Path;

use crate::error::EngineError;

use super::policy::IsolationProgramChange;

/// What the record held for a path when a launch asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramRecordState {
    /// The path had no record and this launch's digest was recorded for it.
    Recorded,
    /// The record holds this launch's digest.
    Unchanged,
    /// The record holds another digest.
    Changed { recorded_digest: String },
}

/// Why the record could not answer. The store's own words are kept.
#[derive(Debug)]
pub struct ProgramRecordUnavailable {
    pub detail: String,
}

impl fmt::Display for ProgramRecordUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.detail)
    }
}

/// The daemon's record of launched programs, over its runtime store.
///
/// Implementations key the record by canonical path and make
/// [`ProgramRecord::record_or_compare`] atomic: of two first launches of one
/// path that both hash, one digest wins under the key and the other is
/// compared against it.
pub trait ProgramRecord: Send + Sync + fmt::Debug {
    /// Record `digest` for `path` when the path has no record, then report how
    /// the record stands against `digest`.
    fn record_or_compare(
        &self,
        path: &str,
        digest: &str,
    ) -> Result<ProgramRecordState, ProgramRecordUnavailable>;

    /// Supersede the record of `path`: close the one holding
    /// `replaced_digest` and record `digest`. A record that no longer holds
    /// `replaced_digest` (another launch superseded it first) is left as it
    /// is and the call still succeeds, since the record then holds a newer
    /// digest of its own.
    fn supersede(
        &self,
        path: &str,
        replaced_digest: &str,
        digest: &str,
    ) -> Result<(), ProgramRecordUnavailable>;
}

/// The one decision about a program with no admitted content identity, made
/// by both isolation modes: record it on its first launch, let it run when
/// its bytes are the recorded ones, and otherwise do what the policy says.
pub(super) fn check_program(
    record: &dyn ProgramRecord,
    on_change: IsolationProgramChange,
    canonical_path: &Path,
    digest: &str,
) -> Result<(), EngineError> {
    let path = canonical_path
        .to_str()
        .ok_or_else(|| EngineError::ProgramRecordUnavailable {
            detail: format!(
                "program {} is not a valid UTF-8 path, so it has no record key",
                canonical_path.display()
            ),
        })?;
    let state = record
        .record_or_compare(path, digest)
        .map_err(|unavailable| EngineError::ProgramRecordUnavailable {
            detail: unavailable.detail,
        })?;
    match state {
        ProgramRecordState::Recorded | ProgramRecordState::Unchanged => Ok(()),
        ProgramRecordState::Changed { recorded_digest } => match on_change {
            IsolationProgramChange::Refuse => Err(EngineError::ProgramChanged {
                path: path.to_owned(),
                recorded_digest,
                found_digest: digest.to_owned(),
            }),
            IsolationProgramChange::RecordAndRun => record
                .supersede(path, &recorded_digest, digest)
                .map_err(|unavailable| EngineError::ProgramRecordUnavailable {
                    detail: unavailable.detail,
                }),
        },
    }
}

#[cfg(test)]
#[path = "program_record_tests.rs"]
mod tests;
