//! A worker that runs a file through `session-exec` names that file's digest.
//!
//! The session runner starts one workspace-relative file. A worker item that
//! uses it must say which bytes it means: the signed environment carries the
//! file's digest, and admission refuses the worker unless the file is a member
//! of a pinned content tree whose manifest records that same digest. The
//! author's number and the signed tree must agree; there is no other source.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Result, anyhow};
use ryeos_engine::contracts::PlanArgument;
use ryeos_state::objects::{
    ExternalContentKind, ExternalContentManifestEntryKind, ExternalContentMode,
    ExternalContentMountRoot, ExternalContentRealization, ExternalContentRealizationSet,
};

use crate::dispatch_error::DispatchError;

/// The program the session runner is published as.
const SESSION_EXEC_PROGRAM: &str = "ryeos-session-exec";

/// The environment variable that carries the target's expected digest.
pub(crate) const TARGET_DIGEST_VARIABLE: &str = "RYEOS_SESSION_EXEC_TARGET_SHA256";

/// The stable code of a worker refused because its `session-exec` target is
/// not pinned by a member of a pinned content tree.
pub(crate) const SESSION_EXEC_TARGET_UNPINNED_CODE: &str = "session_exec_target_unpinned";

/// The stable code of a worker refused because the digest its item names is not
/// the digest of the target in the pinned tree.
pub(crate) const SESSION_EXEC_TARGET_DIGEST_MISMATCH_CODE: &str =
    "session_exec_target_digest_mismatch";

/// Why a `session-exec` worker was refused.
#[derive(Debug)]
pub(super) struct SessionExecTargetRefused {
    pub(super) code: &'static str,
    pub(super) detail: String,
}

impl std::fmt::Display for SessionExecTargetRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for SessionExecTargetRefused {}

fn unpinned(detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(SessionExecTargetRefused {
        code: SESSION_EXEC_TARGET_UNPINNED_CODE,
        detail: detail.into(),
    })
}

fn mismatch(detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(SessionExecTargetRefused {
        code: SESSION_EXEC_TARGET_DIGEST_MISMATCH_CODE,
        detail: detail.into(),
    })
}

pub(super) fn classify_session_exec_target(error: &anyhow::Error) -> Option<DispatchError> {
    let refused = error.downcast_ref::<SessionExecTargetRefused>()?;
    let item = error
        .downcast_ref::<super::program_refusal::AdmittingWorkerItem>()?
        .0
        .as_str();
    Some(DispatchError::LaunchResourceNotFound {
        code: refused.code.to_owned(),
        message: format!("worker item `{item}`: {}", refused.detail),
        binding: Some(item.to_owned()),
    })
}

/// What a realization's manifest records for a path: its entry kind and, for a
/// file, its content digest.
pub(super) type ManifestEntry = (ExternalContentManifestEntryKind, Option<String>);

/// Refuses a worker that runs `session-exec` unless its target is a member of a
/// pinned tree and the signed environment names that member's digest. A worker
/// that does not run `session-exec` is not judged.
pub(super) fn require_session_exec_target_pin(
    program_path: &Path,
    args: &[PlanArgument],
    env: &HashMap<String, String>,
    realizations: &ExternalContentRealizationSet,
    member_entry: impl Fn(&ExternalContentRealization, &str) -> Result<Option<ManifestEntry>>,
) -> Result<()> {
    if program_path.file_name().and_then(|name| name.to_str()) != Some(SESSION_EXEC_PROGRAM) {
        return Ok(());
    }
    let target = match args.first() {
        Some(PlanArgument::Literal { value }) => value.as_str(),
        _ => {
            return Err(unpinned(
                "the target is not a literal workspace-relative path",
            ));
        }
    };
    let (mount, member) = target
        .split_once('/')
        .filter(|(mount, member)| !mount.is_empty() && !member.is_empty())
        .ok_or_else(|| {
            unpinned(format!(
                "target `{target}` is not inside a pinned tree mount"
            ))
        })?;
    let realization = realizations
        .iter()
        .find(|entry| {
            entry.mount_root == ExternalContentMountRoot::Project
                && entry.mount == mount
                && entry.kind == ExternalContentKind::Tree
                && entry.mode == ExternalContentMode::Pinned
        })
        .ok_or_else(|| {
            unpinned(format!(
                "target `{target}` is not a member of a pinned tree"
            ))
        })?;
    let recorded = match member_entry(realization, member)? {
        Some((ExternalContentManifestEntryKind::File, Some(digest))) => digest,
        _ => {
            return Err(unpinned(format!(
                "target `{target}` is not a file member of pinned tree `{}`",
                realization.id
            )));
        }
    };
    let recorded = lillux::Sha256Digest::from_bare_hex(&recorded)
        .map_err(|error| anyhow!("pinned tree manifest digest for `{target}`: {error}"))?;
    let declared = env.get(TARGET_DIGEST_VARIABLE).ok_or_else(|| {
        unpinned(format!(
            "the worker item names no `{TARGET_DIGEST_VARIABLE}` for target `{target}`"
        ))
    })?;
    let declared = lillux::Sha256Digest::parse(declared).map_err(|error| {
        unpinned(format!(
            "`{TARGET_DIGEST_VARIABLE}` is not a tagged sha256: {error}"
        ))
    })?;
    if declared != recorded {
        return Err(mismatch(format!(
            "the worker item names {declared} for target `{target}`, the pinned tree holds {recorded}"
        )));
    }
    Ok(())
}
