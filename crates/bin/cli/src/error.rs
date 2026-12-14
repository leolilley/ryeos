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

    /// A refusal or failure the CLI itself found, in-process. `detail` is the
    /// cause and `fix` what to do about it; the site that refuses names both.
    #[error("{detail}")]
    Local { detail: String, fix: String },

    /// The local node cannot serve a daemon-backed command, and why. The exit
    /// status carries `state`, so a calling program need not read the text.
    /// `detail` is the cause and `fix` what to do about it; the preflight
    /// that finds the state names both.
    #[error("{detail}")]
    NodeState {
        state: NodeUnready,
        detail: String,
        fix: String,
    },

    /// The command already rendered its complete result or diagnostic.
    #[error("{detail}")]
    Reported { detail: String },

    /// A streamed run reached its terminal event, and the read of its final
    /// result then failed. The run itself finished: its record is on the
    /// node, so a calling program must read it, not run the command again.
    /// `detail` is the cause and `fix` how to read the record.
    #[error("{detail}")]
    ResultFetchLost { detail: String, fix: String },

    /// Client-side project-path resolution failed: discovery returned
    /// nothing and no `--no-project` / `--project` was provided, or the
    /// provided path could not be canonicalized.
    #[error("project resolution: {0}")]
    ProjectResolution(String),

    /// The matched command requires a project, so `--no-project` is not a
    /// valid recovery choice.
    #[error("project resolution: {0}")]
    ProjectRequired(String),

    /// With no node, the command named an item of the installed package that
    /// did not verify against the install's publisher trust.
    #[error("command item {item} in the installed package did not verify: {reason}")]
    CommandItemUnverified { item: String, reason: String },

    /// With no node, the command named an installed item that does not
    /// declare it runs before a node exists.
    #[error("command item {item} needs a node, and none exists here")]
    CommandNeedsNode { item: String },
}

impl CliError {
    /// The typed code of a refusal that has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::CommandItemUnverified { .. } => Some("command_item_unverified"),
            Self::CommandNeedsNode { .. } => Some("command_needs_node"),
            Self::ResultFetchLost { .. } => Some("result_fetch_lost"),
            _ => None,
        }
    }
}

/// Fixes shared by many refusals. A refusal with a more particular remedy
/// names its own.
pub mod fix {
    /// The arguments did not fit the command.
    pub const USAGE: &str = "check the arguments with `ryeos help <command>`, then retry";
    /// Something the CLI relies on was not as it must be: not the person's to
    /// repair.
    pub const BUG: &str = "this is a ryeos bug: report it with the command and this message";
    /// An installed bundle declares something this CLI cannot run.
    pub const BUNDLE: &str = "the command's bundle declares something this ryeos cannot run: \
                              update the bundle, or report it to its publisher";
    /// The local node's own files or state could not be read or used.
    pub const NODE: &str = "run `ryeos node doctor` for the cause, then retry";
    /// The command ran and its result is a failure that names its own cause.
    pub const RESULT: &str = "the command ran and reported this failure: correct what it names, \
                              then retry";
    /// The terminal session ended under the command.
    pub const TERMINAL: &str = "run the command again in a terminal that stays open";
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
    /// The diagnostic `main` prints for an error the command did not report
    /// itself: every arm names a headline and the fix.
    pub fn diagnostic(&self) -> crate::tty::Diagnostic {
        let (heading, fix) = match self {
            Self::Config(error) | Self::Dispatch(CliDispatchError::Config(error)) => {
                ("CONFIGURATION FAILED", config_fix(error))
            }
            Self::Transport(error) | Self::Dispatch(CliDispatchError::Transport(error)) => {
                transport_heading_and_fix(error)
            }
            Self::Io(_) => (
                "COMMAND FAILED",
                "check that the path it names exists and is readable, then retry".to_string(),
            ),
            Self::Local { fix, .. } => ("COMMAND FAILED", fix.clone()),
            Self::NodeState { state, fix, .. } => (node_state_heading(*state), fix.clone()),
            Self::Reported { .. } => ("COMMAND FAILED", "see the report above".to_string()),
            Self::ResultFetchLost { fix, .. } => ("RESULT NOT READ", fix.clone()),
            Self::ProjectResolution(_) => (
                "PROJECT RESOLUTION FAILED",
                "pass `--project <DIR>` or `--no-project` explicitly; either selector may \
                 appear before or after the command"
                    .to_string(),
            ),
            Self::ProjectRequired(_) => (
                "PROJECT RESOLUTION FAILED",
                "run from the intended project or pass `--project <DIR>` explicitly".to_string(),
            ),
            Self::CommandItemUnverified { .. } => (
                "COMMAND REFUSED",
                "reinstall ryeos so its command items verify against the install's publisher \
                 trust, then retry"
                    .to_string(),
            ),
            Self::CommandNeedsNode { .. } => (
                "COMMAND REFUSED",
                "create a node with `ryeos init`, then retry".to_string(),
            ),
        };
        let mut diagnostic =
            crate::tty::Diagnostic::error(self.to_string(), fix).with_heading(heading);
        if let Self::Transport(CliTransportError::HttpError { status, .. })
        | Self::Dispatch(CliDispatchError::Transport(CliTransportError::HttpError {
            status,
            ..
        })) = self
        {
            diagnostic = diagnostic.with_context(format!("HTTP status {status}"));
        }
        diagnostic
    }
}

fn config_fix(error: &CliConfigError) -> String {
    match error {
        CliConfigError::InvalidExecuteRef { path, .. } => {
            format!("correct the `execute` ref in {path}, then retry")
        }
    }
}

fn node_state_heading(state: NodeUnready) -> &'static str {
    match state {
        NodeUnready::NotInitialized => "NODE NOT INITIALIZED",
        NodeUnready::NotRunning => "NODE NOT RUNNING",
        NodeUnready::Starting => "NODE STARTING",
        NodeUnready::Unresponsive => "NODE UNRESPONSIVE",
    }
}

fn transport_heading_and_fix(error: &CliTransportError) -> (&'static str, String) {
    match error {
        CliTransportError::DaemonJsonMissing { .. } | CliTransportError::Unreachable { .. } => (
            "NODE UNAVAILABLE",
            "run `ryeos node status`, then `ryeos start` if the node is offline".to_string(),
        ),
        CliTransportError::DaemonJsonMalformed { .. } => (
            "NODE METADATA UNREADABLE",
            "run `ryeos node status`; if no node is running, `ryeos start` writes it again"
                .to_string(),
        ),
        CliTransportError::HttpError { status, .. } => ("DAEMON REQUEST FAILED", http_fix(*status)),
        CliTransportError::BodyDecode { .. } => (
            "DAEMON REPLY UNREADABLE",
            "this `ryeos` and the running node may be from different releases: after an \
             upgrade, restart the node with `ryeos stop` then `ryeos start`"
                .to_string(),
        ),
        CliTransportError::SigningKeyMissing { .. } => (
            "SIGNING KEY MISSING",
            "run `ryeos init` to create this node's keys, or set RYEOS_CLIENT_KEY to a key \
             you hold"
                .to_string(),
        ),
        CliTransportError::SigningKeyUnloadable { .. } => (
            "SIGNING KEY UNREADABLE",
            "check the key file's permissions and contents: it must be the key `ryeos init` \
             wrote, readable by you"
                .to_string(),
        ),
        CliTransportError::ClientKeyUnreadable { .. } => (
            "SIGNING KEY UNREADABLE",
            "point RYEOS_CLIENT_KEY at a readable key file, or unset it to use this node's \
             operator key"
                .to_string(),
        ),
        CliTransportError::AudienceDiscoveryFailed { .. } => (
            "REMOTE NODE UNREACHABLE",
            "check the remote node's address and that it is online, then retry".to_string(),
        ),
    }
}

fn http_fix(status: u16) -> String {
    match status {
        401 | 403 => "the key in use may not run this: use the node's operator key, or ask the \
                      node's operator for a grant"
            .to_string(),
        404 => "run `ryeos help` to see the commands this node serves".to_string(),
        400..=499 => {
            "check the command's arguments with `ryeos help <command>`, then retry".to_string()
        }
        _ => "run `ryeos node doctor`; the node's log has the detail".to_string(),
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
        let hint = diagnostic.fix().expect("project resolution fix");
        assert!(hint.contains("--project <DIR>"));
        assert!(!hint.contains("--no-project"));
    }

    #[test]
    fn optional_project_error_documents_both_global_selector_positions() {
        let diagnostic = CliError::ProjectResolution("project not found".into()).diagnostic();
        let hint = diagnostic.fix().expect("project resolution fix");
        assert!(hint.contains("--project <DIR>"));
        assert!(hint.contains("--no-project"));
        assert!(hint.contains("before or after"));
    }

    #[test]
    fn a_node_state_refusal_carries_its_producers_fix_and_a_headline() {
        let diagnostic = CliError::NodeState {
            state: NodeUnready::NotRunning,
            detail: "ryeos is initialized but not running".into(),
            fix: "run `ryeos start`".into(),
        }
        .diagnostic();
        assert_eq!(diagnostic.heading.as_deref(), Some("NODE NOT RUNNING"));
        assert_eq!(diagnostic.message, "ryeos is initialized but not running");
        assert_eq!(diagnostic.fix(), Some("run `ryeos start`"));
        assert_eq!(
            crate::tty::diagnostic_lines(&diagnostic, crate::tty::TerminalCapabilities::plain(80)),
            ["ERROR NODE NOT RUNNING: ryeos is initialized but not running - run `ryeos start`"]
        );
    }

    #[test]
    fn daemon_http_refusals_name_a_fix_for_their_status() {
        let fix = |status| {
            CliError::Transport(CliTransportError::HttpError {
                status,
                body: String::new(),
            })
            .diagnostic()
            .fix()
            .map(str::to_owned)
            .expect("fix")
        };
        assert!(fix(403).contains("grant"));
        assert!(fix(404).contains("`ryeos help`"));
        assert!(fix(422).contains("`ryeos help <command>`"));
        assert!(fix(500).contains("`ryeos node doctor`"));
        let diagnostic = CliError::Transport(CliTransportError::HttpError {
            status: 500,
            body: String::new(),
        })
        .diagnostic();
        assert_eq!(diagnostic.context, ["HTTP status 500"]);
    }

    #[test]
    fn a_configuration_refusal_names_the_file_to_correct() {
        let diagnostic = CliError::Config(CliConfigError::InvalidExecuteRef {
            path: "/p/.ryeos/config.yaml".into(),
            item_ref: "x".into(),
            detail: "bad".into(),
        })
        .diagnostic();
        assert_eq!(diagnostic.heading.as_deref(), Some("CONFIGURATION FAILED"));
        assert!(
            diagnostic
                .fix()
                .is_some_and(|fix| fix.contains("/p/.ryeos/config.yaml"))
        );
    }
}
