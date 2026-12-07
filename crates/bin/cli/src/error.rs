// ---------------------------------------------------------------------------
// Config errors — config parsing failures (exit 78)
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CliConfigError {
    #[error("invalid `execute` ref \"{item_ref}\" in {path}: {detail}")]
    InvalidExecuteRef {
        path: String,
        item_ref: String,
        detail: String,
    },
}

/// Why `text`, typed by an operator, is not a key fingerprint (exactly 64
/// lowercase hex, without prefix), or `None` when it is one. When only the case
/// is wrong the reason names the lowercased form; `prefix` is re-attached to it
/// so the suggestion reads like what was typed.
pub(crate) fn typed_fingerprint_refusal(text: &str, prefix: &str) -> Option<String> {
    let error = lillux::crypto::Fingerprint::parse(text).err()?;
    let lower = text.to_ascii_lowercase();
    if lillux::crypto::Fingerprint::parse(&lower).is_ok() {
        Some(format!("{error}; did you mean `{prefix}{lower}`?"))
    } else {
        Some(error.to_string())
    }
}

// ---------------------------------------------------------------------------
// Transport errors — network / signing failures, owned by the shared client
// transport
// ---------------------------------------------------------------------------

pub use ryeos_client_transport::TransportError as CliTransportError;

// ---------------------------------------------------------------------------
// Dispatch errors — runtime failures during command execution
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CliDispatchError {
    #[error(transparent)]
    Transport(#[from] CliTransportError),

    #[error(transparent)]
    Config(#[from] CliConfigError),
}

// ---------------------------------------------------------------------------
// Top-level CLI error — mapped to exit codes
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error(transparent)]
    Config(#[from] CliConfigError),

    #[error(transparent)]
    Dispatch(#[from] CliDispatchError),

    #[error(transparent)]
    Transport(#[from] CliTransportError),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Failure inside a hardcoded lifecycle/bootstrap command.
    /// These run in-process without daemon dispatch.
    #[error("{detail}")]
    Local { detail: String },

    /// The local node cannot serve a daemon-backed command, and why. The exit
    /// status carries `state`, so a calling program need not read the text.
    #[error("{detail}")]
    NodeState { state: NodeUnready, detail: String },

    /// The command already rendered its complete result or diagnostic.
    #[error("{detail}")]
    Reported { detail: String },

    /// Client-side project-path resolution failed: discovery returned
    /// nothing and no `--no-project` / `--project` was provided, or the
    /// provided path could not be canonicalized.
    #[error("project resolution: {0}")]
    ProjectResolution(String),

    /// The matched command requires a project, so `--no-project` is not a
    /// valid recovery choice.
    #[error("project resolution: {0}")]
    ProjectRequired(String),
}

/// Why the local node cannot serve a daemon-backed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeUnready {
    /// There is no initialized node at the app root.
    NotInitialized,
    /// The node is initialized and no daemon serves it: stopped, stale
    /// lifecycle metadata, or a failed startup. Start it.
    NotRunning,
    /// A daemon is still starting. Wait and retry; do not start another.
    Starting,
    /// A daemon is live but did not answer usably. Retry; do not start another.
    Unresponsive,
}

impl CliError {
    pub fn diagnostic(&self) -> crate::tty::Diagnostic {
        let mut diagnostic = crate::tty::Diagnostic::error(self.to_string());
        match self {
            Self::Config(_) | Self::Dispatch(CliDispatchError::Config(_)) => {
                diagnostic.heading = Some("CONFIGURATION FAILED".to_string());
                diagnostic.hint = Some(crate::tty::Hint::new(
                    "run `ryeos node doctor` for verified node diagnostics",
                ));
            }
            Self::Transport(CliTransportError::DaemonJsonMissing { .. })
            | Self::Transport(CliTransportError::Unreachable { .. })
            | Self::Dispatch(CliDispatchError::Transport(
                CliTransportError::DaemonJsonMissing { .. } | CliTransportError::Unreachable { .. },
            )) => {
                diagnostic.heading = Some("NODE UNAVAILABLE".to_string());
                diagnostic.hint = Some(crate::tty::Hint::new(
                    "run `ryeos node status`, then `ryeos start` if the node is offline",
                ));
            }
            Self::Transport(CliTransportError::HttpError { status, .. })
            | Self::Dispatch(CliDispatchError::Transport(CliTransportError::HttpError {
                status,
                ..
            })) => {
                diagnostic.heading = Some("DAEMON REQUEST FAILED".to_string());
                diagnostic.context.push(format!("HTTP status {status}"));
                diagnostic.hint = Some(crate::tty::Hint::new(
                    "run `ryeos node doctor` for verified node diagnostics",
                ));
            }
            Self::ProjectResolution(_) => {
                diagnostic.heading = Some("PROJECT RESOLUTION FAILED".to_string());
                diagnostic.hint = Some(crate::tty::Hint::new(
                    "pass `--project <DIR>` or `--no-project` explicitly; either selector may appear before or after the command",
                ));
            }
            Self::ProjectRequired(_) => {
                diagnostic.heading = Some("PROJECT RESOLUTION FAILED".to_string());
                diagnostic.hint = Some(crate::tty::Hint::new(
                    "run from the intended project or pass `--project <DIR>` explicitly",
                ));
            }
            Self::Reported { .. } => {}
            _ => {}
        }
        diagnostic
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_project_error_does_not_recommend_no_project() {
        let diagnostic =
            CliError::ProjectRequired("command 'bundle-smoke' requires a project".into())
                .diagnostic();
        let hint = diagnostic.hint.expect("project resolution hint").0;
        assert!(hint.contains("--project <DIR>"));
        assert!(!hint.contains("--no-project"));
    }

    #[test]
    fn optional_project_error_documents_both_global_selector_positions() {
        let diagnostic = CliError::ProjectResolution("project not found".into()).diagnostic();
        let hint = diagnostic.hint.expect("project resolution hint").0;
        assert!(hint.contains("--project <DIR>"));
        assert!(hint.contains("--no-project"));
        assert!(hint.contains("before or after"));
    }
}
