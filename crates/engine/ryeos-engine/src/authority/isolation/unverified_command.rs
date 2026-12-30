//! A launch command that carries no admitted content identity.
//!
//! Both isolation modes read such a command the same way: from its requested
//! spelling and from the file that spelling resolves to. A command spelled
//! under, and resolving onto, the node policy's system runtime surface runs
//! from its resolved path. Node and bundle code is told apart from everything
//! else, such as an operator or project interpreter, whose opened bytes are
//! captured so that only that copy runs.

use std::path::{Path, PathBuf};

use crate::error::{CommandCaptureStep, EngineError};

use super::{is_lexically_on_system_runtime_surface, is_on_system_runtime_surface};

/// Where a command with no admitted content identity lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UnverifiedCommandClass {
    /// Spelled under and resolved onto the system runtime surface. It runs
    /// from its resolved path.
    SystemSurface,
    /// Node or bundle code.
    NodeOrBundle,
    /// Anything else. Its opened bytes are captured and only that copy runs.
    Captured,
}

/// The facts a command is classified against.
pub(super) struct UnverifiedCommandPlace<'a> {
    /// The command as requested. It is absolute.
    pub lexical: &'a Path,
    /// The file the requested spelling resolves to.
    pub canonical: &'a Path,
    /// The node's app root on the host.
    pub app_root: Option<&'a Path>,
    /// Where a launch sees the node's app root.
    pub app_root_destination: Option<&'a Path>,
    /// For a runtime-workspace project, where a launch sees the project and
    /// the project's resolved directory. Code inside it is project code even
    /// when the workspace lives under the app root.
    pub runtime_workspace_project: Option<(&'a Path, &'a Path)>,
    /// The roots of the bundles the launch may read.
    pub bundle_roots: &'a [PathBuf],
}

/// Classify a command that carries no admitted content identity.
pub(super) fn classify_unverified_command(
    place: &UnverifiedCommandPlace<'_>,
) -> UnverifiedCommandClass {
    let UnverifiedCommandPlace {
        lexical,
        canonical,
        app_root,
        app_root_destination,
        runtime_workspace_project,
        bundle_roots,
    } = *place;
    if is_lexically_on_system_runtime_surface(lexical) && is_on_system_runtime_surface(canonical) {
        return UnverifiedCommandClass::SystemSurface;
    }
    let is_runtime_workspace_project_code =
        runtime_workspace_project.is_some_and(|(destination, _)| lexical.starts_with(destination));
    let is_node_code = app_root.is_some_and(|root| {
        canonical.starts_with(root)
            && !(is_runtime_workspace_project_code
                && runtime_workspace_project
                    .is_some_and(|(_, canonical_project)| canonical.starts_with(canonical_project)))
    }) || app_root_destination
        .is_some_and(|root| lexical.starts_with(root) && !is_runtime_workspace_project_code);
    let is_bundle_code = bundle_roots.iter().any(|root| {
        lexical.starts_with(root)
            || lillux::canonicalize_existing_path(root)
                .ok()
                .is_some_and(|root| canonical.starts_with(root))
    });
    if is_node_code || is_bundle_code {
        UnverifiedCommandClass::NodeOrBundle
    } else {
        UnverifiedCommandClass::Captured
    }
}

/// What a command on the system runtime surface is, for the record of
/// launched programs.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SystemCommand {
    /// Only root can change the file. Its bytes hash to `digest` and it runs
    /// from its resolved path.
    Fixed { digest: String },
    /// Someone other than root can change the file. It is read and run as
    /// any other command with no admitted identity: its opened bytes are
    /// captured and only that copy runs.
    Changeable,
    /// Root owns it but it is larger than the per-file ceiling, so its bytes
    /// are not read: it runs from its resolved path, as it did before the
    /// record, and is not recorded.
    TooLarge,
}

/// Read a command on the system runtime surface from one opened descriptor:
/// who may change it, and its digest. Both isolation modes ask the same
/// question here.
pub(super) fn inspect_system_command(
    canonical: &Path,
    max_bytes: u64,
) -> Result<SystemCommand, EngineError> {
    let file = lillux::open_pinned_regular_file_no_follow(canonical)
        .and_then(|file| file.try_clone_descriptor())
        .map_err(|error| {
            not_captured(
                CommandCaptureStep::Read,
                format!("command {} cannot be opened: {error}", canonical.display()),
            )
        })?;
    let observation = lillux::observe_open_regular_file(&file).map_err(|error| {
        not_captured(
            CommandCaptureStep::Read,
            format!(
                "command {} cannot be inspected: {error}",
                canonical.display()
            ),
        )
    })?;
    let root_only = observation.is_changeable_only_by_root().map_err(|error| {
        not_captured(
            CommandCaptureStep::Read,
            format!(
                "command {} owner cannot be inspected: {error}",
                canonical.display()
            ),
        )
    })?;
    if !root_only {
        return Ok(SystemCommand::Changeable);
    }
    if observation.size() > max_bytes {
        return Ok(SystemCommand::TooLarge);
    }
    let (content, _) =
        super::read_regular_file_handle_limited("command", canonical, file, max_bytes)
            .map_err(|error| not_captured(CommandCaptureStep::Read, error.to_string()))?;
    Ok(SystemCommand::Fixed {
        digest: lillux::sha256_hex(&content),
    })
}

pub(super) fn not_captured(step: CommandCaptureStep, detail: String) -> EngineError {
    EngineError::CommandNotCaptured { step, detail }
}

/// Refuse a command that is not an absolute path. A bare name would be found
/// through `PATH` at spawn with nothing checked; both isolation modes refuse
/// it here, with one code.
pub(super) fn require_absolute_command(lexical: &Path) -> Result<(), EngineError> {
    if lexical.is_absolute() {
        return Ok(());
    }
    Err(not_captured(
        CommandCaptureStep::NotAbsolute,
        format!("command path must be absolute: {}", lexical.display()),
    ))
}

/// Resolve an absolute command path to the file it names.
pub(super) fn resolve_unverified_command(lexical: &Path) -> Result<PathBuf, EngineError> {
    lillux::canonicalize_existing_path(lexical).map_err(|error| {
        not_captured(
            CommandCaptureStep::Resolve,
            format!("command {} cannot be resolved: {error}", lexical.display()),
        )
    })
}

/// Capture the bytes of an already-resolved command into a kernel-sealed
/// executable copy for a disabled-isolation launch. The file is opened
/// without following a link, read within `max_bytes`, required to be
/// executable, and the requested spelling must still resolve to the same file
/// after the read. The returned descriptor names the copy; nothing reopens a
/// path after the bytes are taken.
pub(super) fn seal_unverified_command_for_disabled(
    lexical: &Path,
    canonical: &Path,
    max_bytes: u64,
) -> Result<(lillux::InheritedDescriptorAuthority, String), EngineError> {
    let (content, metadata) =
        super::read_regular_file_bytes_limited("command", canonical, max_bytes)
            .map_err(|error| not_captured(CommandCaptureStep::Read, error.to_string()))?;
    let executable = metadata.is_executable().map_err(|error| {
        not_captured(
            CommandCaptureStep::Read,
            format!(
                "command {} mode cannot be inspected: {error}",
                canonical.display()
            ),
        )
    })?;
    if !executable {
        return Err(not_captured(
            CommandCaptureStep::NotExecutable,
            format!("command {} is not executable", canonical.display()),
        ));
    }
    let observed = resolve_unverified_command(lexical)?;
    if observed != canonical {
        return Err(not_captured(
            CommandCaptureStep::Changed,
            format!(
                "command {} resolved to {} while its bytes were read from {}",
                lexical.display(),
                observed.display(),
                canonical.display()
            ),
        ));
    }
    let handle =
        lillux::sealed_executable_memfd(c"ryeos-captured-command", &content).map_err(|error| {
            not_captured(
                CommandCaptureStep::Seal,
                format!("seal command {}: {error}", canonical.display()),
            )
        })?;
    Ok((handle, lillux::cas::sha256_hex(&content)))
}

#[cfg(test)]
#[path = "unverified_command_tests.rs"]
mod tests;
