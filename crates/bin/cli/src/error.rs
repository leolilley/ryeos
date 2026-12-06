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

    /// A local refusal that carries its own stable code (see [`CodedRefusal`]).
    #[error(transparent)]
    Refused(CodedRefusal),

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

/// A refusal that names its cause by a stable machine code, so a program
/// reading `--json` need not parse the text. The code is snake_case, checked
/// when the refusal is built; `details` carries any typed fields the source
/// refusal had (a daemon's, for instance).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct CodedRefusal {
    code: String,
    message: String,
    details: Option<serde_json::Value>,
}

impl CodedRefusal {
    /// Build a refusal. `code` must be snake_case (lowercase ASCII letters,
    /// digits and underscores, starting with a letter) and not one of the
    /// CLI's own `cli_*` codes.
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Option<serde_json::Value>,
    ) -> Result<Self, String> {
        let code = code.into();
        if !is_snake_case_code(&code) {
            return Err(format!("`{code}` is not a snake_case refusal code"));
        }
        if code.starts_with("cli_") {
            return Err(format!("`{code}` is reserved for the CLI's own codes"));
        }
        Ok(Self {
            code,
            message: message.into(),
            details,
        })
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn details(&self) -> Option<&serde_json::Value> {
        self.details.as_ref()
    }
}

fn is_snake_case_code(code: &str) -> bool {
    let mut chars = code.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_lowercase())
        && code.len() <= 96
        && code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !code.ends_with('_')
        && !code.contains("__")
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
    /// Classify a local failure from the error chain it came from. A layer
    /// that is a typed refusal keeps its own code: a [`CodedRefusal`], the
    /// bundle-resign refusals, the trust registry's, or the transport's
    /// unusable client key. Nothing is read out of message text, so rewording
    /// a message never changes a code. The message is `context` (when given)
    /// followed by the whole chain, so the text is what it always was.
    pub fn from_local_chain(
        context: Option<&str>,
        error: &(dyn std::error::Error + 'static),
        rendered: String,
    ) -> Self {
        let message = match context {
            Some(context) => format!("{context}: {rendered}"),
            None => rendered,
        };
        let mut layer: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(current) = layer {
            if let Some(code) = typed_code_of(current) {
                let details = current
                    .downcast_ref::<CodedRefusal>()
                    .and_then(|carried| carried.details.clone());
                return match CodedRefusal::new(code, message.clone(), details) {
                    Ok(refusal) => Self::Refused(refusal),
                    // A typed source whose code is not a valid public code
                    // is a defect in that source, not a reason to lose the
                    // failure.
                    Err(_) => Self::Local { detail: message },
                };
            }
            layer = current.source();
        }
        Self::Local { detail: message }
    }

    /// The stable machine code of this failure. A coded refusal keeps its own;
    /// every other failure has one of the closed `cli_*` codes, with
    /// `cli_internal` for a local failure that carries none.
    pub fn code(&self) -> &str {
        match self {
            Self::Refused(refusal) => refusal.code(),
            Self::Config(_) | Self::Dispatch(CliDispatchError::Config(_)) => "cli_config_invalid",
            Self::Dispatch(CliDispatchError::Transport(error)) | Self::Transport(error) => {
                transport_code(error)
            }
            Self::Io(_) => "cli_io_failed",
            Self::Local { .. } => "cli_internal",
            Self::NodeState { state, .. } => match state {
                NodeUnready::NotInitialized => "cli_node_not_initialized",
                NodeUnready::NotRunning => "cli_node_not_running",
                NodeUnready::Starting => "cli_node_starting",
                NodeUnready::Unresponsive => "cli_node_unresponsive",
            },
            Self::Reported { .. } => "cli_reported",
            Self::ProjectResolution(_) => "cli_project_resolution_failed",
            Self::ProjectRequired(_) => "cli_project_required",
        }
    }

    /// `{"error":{"code","message","details"?}}`: the whole of stdout when a
    /// `--json` command fails.
    pub fn json_error(&self) -> serde_json::Value {
        let mut error = serde_json::json!({ "code": self.code(), "message": self.to_string() });
        if let Self::Refused(refusal) = self
            && let Some(details) = refusal.details()
        {
            error["details"] = details.clone();
        }
        serde_json::json!({ "error": error })
    }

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

/// The code a typed refusal layer carries, when it is one.
fn typed_code_of(layer: &(dyn std::error::Error + 'static)) -> Option<String> {
    if let Some(carried) = layer.downcast_ref::<CodedRefusal>() {
        return Some(carried.code.clone());
    }
    if let Some(resign) = layer.downcast_ref::<crate::lifecycle_bundle_resign::ResignError>() {
        return Some(resign.code().to_owned());
    }
    if let Some(trust) = layer.downcast_ref::<ryeos_engine::trust::TrustError>() {
        return Some(trust.code().to_owned());
    }
    if let Some(transport) = layer.downcast_ref::<CliTransportError>() {
        return transport_refusal_code(transport).map(str::to_owned);
    }
    None
}

/// The transport failures that are refusals with a code of their own. Every
/// variant is named, so a new one fails to compile until it is decided.
fn transport_refusal_code(error: &CliTransportError) -> Option<&'static str> {
    match error {
        CliTransportError::ClientKeyUnreadable { .. } => Some("client_key_unreadable"),
        CliTransportError::DaemonJsonMissing { .. }
        | CliTransportError::DaemonJsonMalformed { .. }
        | CliTransportError::Unreachable { .. }
        | CliTransportError::HttpError { .. }
        | CliTransportError::BodyDecode { .. }
        | CliTransportError::SigningKeyMissing { .. }
        | CliTransportError::SigningKeyUnloadable { .. }
        | CliTransportError::AudienceDiscoveryFailed { .. } => None,
    }
}

fn transport_code(error: &CliTransportError) -> &'static str {
    match error {
        CliTransportError::DaemonJsonMissing { .. } | CliTransportError::Unreachable { .. } => {
            "cli_node_unavailable"
        }
        CliTransportError::HttpError { .. } => "cli_daemon_request_failed",
        CliTransportError::DaemonJsonMalformed { .. } => "cli_config_invalid",
        CliTransportError::BodyDecode { .. } => "cli_transport_failed",
        CliTransportError::SigningKeyMissing { .. }
        | CliTransportError::SigningKeyUnloadable { .. }
        | CliTransportError::ClientKeyUnreadable { .. } => "cli_signing_key_failed",
        CliTransportError::AudienceDiscoveryFailed { .. } => "cli_transport_failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_code_must_be_snake_case_and_not_a_cli_code() {
        assert!(CodedRefusal::new("init_host_check_refused", "m", None).is_ok());
        for bad in ["", "Init", "a b", "a__b", "a_", "1a", "cli_internal", "a-b"] {
            assert!(CodedRefusal::new(bad, "m", None).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_typed_refusal_keeps_its_code_under_context_lines_and_text_alone_codes_nothing() {
        let typed =
            anyhow::Error::new(crate::lifecycle_bundle_resign::ResignError::RegistryRootRequired)
                .context("resign the bundle")
                .context("load verified node config");
        let error = CliError::from_local_chain(None, typed.as_ref(), format!("{typed:#}"));
        assert_eq!(error.code(), "bundle_resign_registry_root_required");
        assert!(error.to_string().starts_with("load verified node config:"));
        // Message text that merely looks like a code is not one.
        let lookalike = anyhow::anyhow!("trust_node_identity_unavailable: only words");
        let error = CliError::from_local_chain(None, lookalike.as_ref(), format!("{lookalike:#}"));
        assert_eq!(error.code(), "cli_internal");
        // An explicit carrier survives the same wrapping, details included.
        let carried =
            CodedRefusal::new("x_refused", "m", Some(serde_json::json!({"k": 1}))).unwrap();
        let wrapped = anyhow::Error::new(carried).context("outer");
        let error = CliError::from_local_chain(None, wrapped.as_ref(), format!("{wrapped:#}"));
        assert_eq!(error.code(), "x_refused");
        assert_eq!(error.json_error()["error"]["details"]["k"], 1);
    }

    /// Every variant answers with a code that is valid and, unless the
    /// variant carries its own, a `cli_*` code. An exhaustive match here makes
    /// a new variant fail to compile until it is classified.
    #[test]
    fn every_cli_error_variant_has_a_closed_code() {
        let refused =
            CodedRefusal::new("x_refused", "m", Some(serde_json::json!({"k": 1}))).unwrap();
        let samples = vec![
            CliError::Config(CliConfigError::InvalidExecuteRef {
                path: "p".into(),
                item_ref: "r".into(),
                detail: "d".into(),
            }),
            CliError::Io(std::io::Error::other("io")),
            CliError::Local { detail: "d".into() },
            CliError::NodeState {
                state: NodeUnready::NotRunning,
                detail: "d".into(),
            },
            CliError::Reported { detail: "d".into() },
            CliError::ProjectResolution("p".into()),
            CliError::ProjectRequired("p".into()),
            CliError::Refused(refused),
        ];
        for sample in &samples {
            let expected_own = match sample {
                CliError::Refused(_) => true,
                CliError::Config(_)
                | CliError::Dispatch(_)
                | CliError::Transport(_)
                | CliError::Io(_)
                | CliError::Local { .. }
                | CliError::NodeState { .. }
                | CliError::Reported { .. }
                | CliError::ProjectResolution(_)
                | CliError::ProjectRequired(_) => false,
            };
            let code = sample.code();
            assert!(is_snake_case_code(code), "{code}");
            assert_eq!(!code.starts_with("cli_"), expected_own, "{code}");
        }
        let json = samples.last().unwrap().json_error();
        assert_eq!(json["error"]["code"], "x_refused");
        assert_eq!(json["error"]["details"]["k"], 1);
    }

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
