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

    /// A local refusal that carries its own stable code (see [`CodedRefusal`]).
    #[error(transparent)]
    Refused(CodedRefusal),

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

    /// A command item names a handler this ryeos was built without.
    #[error("command item {item} names the handler {handler}, which this ryeos was built without")]
    CommandHandlerNotBuilt { item: String, handler: String },

    /// A command item names a handler setting that handler needs, and the
    /// signed item does not carry it.
    #[error("command item {item} has no `{setting}` setting, which its handler needs")]
    CommandItemSettingMissing { item: String, setting: String },

    /// A command item's handler settings do not read as that handler's
    /// settings.
    #[error("command item {item} has settings its handler cannot use: {reason}")]
    CommandItemSettingInvalid { item: String, reason: String },

    /// Two or more items of the installed package carry one name; each is
    /// refused, naming every file.
    #[error("command item {item} is given by more than one installed file: {}", files.join(", "))]
    CommandItemNameDuplicate { item: String, files: Vec<String> },

    /// An item of the installed package that resolves from the package does
    /// not say whether it needs a node (`availability: node` or `any`).
    #[error(
        "command item {item} resolves from the installed package and declares no availability \
         (node or any)"
    )]
    CommandItemAvailabilityMissing { item: String },
}

/// A refusal that names its cause by a stable machine code, so a program
/// reading `--json` need not parse the text. The code is snake_case, checked
/// when the refusal is built; `fix` is what to do about it, required like
/// every refusal's; `details` carries any typed fields the source refusal had
/// (a daemon's, for instance).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct CodedRefusal {
    code: String,
    message: String,
    fix: String,
    details: Option<serde_json::Value>,
}

impl CodedRefusal {
    /// Build a refusal. `code` must be snake_case (lowercase ASCII letters,
    /// digits and underscores, starting with a letter) and not one of the
    /// CLI's own `cli_*` codes.
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        fix: impl Into<String>,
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
            fix: fix.into(),
            details,
        })
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn fix(&self) -> &str {
        &self.fix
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
    /// Classify a local failure from the error chain it came from. A layer
    /// that is a typed refusal keeps its own code: a [`CodedRefusal`], the
    /// bundle-resign refusals, the trust registry's, or the transport's
    /// unusable client key. Nothing is read out of message text, so rewording
    /// a message never changes a code. The message is `context` (when given)
    /// followed by the whole chain, so the text is what it always was. `fix`
    /// is the calling command's own; a carried [`CodedRefusal`] keeps its own
    /// fix instead.
    pub fn from_local_chain(
        context: Option<&str>,
        error: &(dyn std::error::Error + 'static),
        rendered: String,
        fix: &str,
    ) -> Self {
        let message = match context {
            Some(context) => format!("{context}: {rendered}"),
            None => rendered,
        };
        let mut layer: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(current) = layer {
            if let Some(code) = typed_code_of(current) {
                let carried = current.downcast_ref::<CodedRefusal>();
                let details = carried.and_then(|carried| carried.details.clone());
                let fix = carried.map_or(fix, |carried| carried.fix.as_str());
                return match CodedRefusal::new(code, message.clone(), fix, details) {
                    Ok(refusal) => Self::Refused(refusal),
                    // A typed source whose code is not a valid public code
                    // is a defect in that source, not a reason to lose the
                    // failure.
                    Err(_) => Self::Local {
                        detail: message,
                        fix: fix.to_owned(),
                    },
                };
            }
            layer = current.source();
        }
        Self::Local {
            detail: message,
            fix: fix.to_owned(),
        }
    }

    /// The stable machine code of this failure. A coded refusal keeps its own,
    /// as do a lost result read and the two package-command refusals; every
    /// other failure has one of the closed `cli_*` codes, with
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
            Self::ResultFetchLost { .. } => "result_fetch_lost",
            Self::CommandItemUnverified { .. } => "command_item_unverified",
            Self::CommandNeedsNode { .. } => "command_needs_node",
            Self::CommandHandlerNotBuilt { .. } => "command_handler_not_built",
            Self::CommandItemSettingMissing { .. } => "command_item_setting_missing",
            Self::CommandItemSettingInvalid { .. } => "command_item_setting_invalid",
            Self::CommandItemNameDuplicate { .. } => "command_item_name_duplicate",
            Self::CommandItemAvailabilityMissing { .. } => "command_item_availability_missing",
        }
    }

    /// `{"error":{"code","message","fix","details"?}}`: the whole of stdout
    /// when a `--json` command fails. `fix` is the diagnostic's own, so a
    /// script reads the same fix the person at the terminal does.
    pub fn json_error(&self) -> serde_json::Value {
        let mut error = serde_json::json!({
            "code": self.code(),
            "message": self.to_string(),
            "fix": self.diagnostic().fix().unwrap_or_default(),
        });
        if let Self::Refused(refusal) = self
            && let Some(details) = refusal.details()
        {
            error["details"] = details.clone();
        }
        if let Some(refusal) = self.daemon_refusal() {
            error["details"] = refusal.details();
        }
        serde_json::json!({ "error": error })
    }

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
            Self::Refused(refusal) => ("COMMAND FAILED", refusal.fix().to_owned()),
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
            Self::CommandHandlerNotBuilt { .. } => (
                "COMMAND REFUSED",
                "use a ryeos built with this command, or reinstall ryeos so its package matches \
                 this binary"
                    .to_string(),
            ),
            Self::CommandItemNameDuplicate { .. } => (
                "COMMAND REFUSED",
                "reinstall ryeos so no two bundles ship a command item of one name, then retry"
                    .to_string(),
            ),
            Self::CommandItemSettingMissing { .. }
            | Self::CommandItemSettingInvalid { .. }
            | Self::CommandItemAvailabilityMissing { .. } => (
                "COMMAND REFUSED",
                "reinstall ryeos so its command items carry the settings their handlers read, \
                 then retry"
                    .to_string(),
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
        if let Some(refusal) = self.daemon_refusal() {
            for line in refusal.context_lines() {
                diagnostic = diagnostic.with_context(line);
            }
        }
        diagnostic
    }

    /// The typed refusal a daemon answered with, read from the HTTP error
    /// body: nothing is read out of any text that is not a JSON object.
    fn daemon_refusal(&self) -> Option<DaemonRefusal> {
        let (Self::Transport(CliTransportError::HttpError { status, body })
        | Self::Dispatch(CliDispatchError::Transport(CliTransportError::HttpError {
            status,
            body,
        }))) = self
        else {
            return None;
        };
        DaemonRefusal::read(*status, body)
    }
}

/// A daemon's refusal as its HTTP error body states it: the status, the typed
/// `code` when the body carries a valid one, the whole body, and, for a refusal
/// the daemon passed on from a peer node (`remote_http_error`), the peer's own
/// answer, which is the peer's refusal and not the daemon's.
struct DaemonRefusal {
    status: u16,
    code: Option<String>,
    body: serde_json::Value,
    peer: Option<PeerRefusal>,
}

struct PeerRefusal {
    url: Option<String>,
    status: Option<u64>,
    code: Option<String>,
    body: serde_json::Value,
}

impl DaemonRefusal {
    fn read(status: u16, body: &str) -> Option<Self> {
        let body: serde_json::Value = serde_json::from_str(body).ok()?;
        let object = body.as_object()?;
        let valid_code = |value: Option<&serde_json::Value>| {
            value
                .and_then(serde_json::Value::as_str)
                .filter(|code| is_snake_case_code(code))
                .map(str::to_owned)
        };
        let code = valid_code(object.get("code"));
        let peer = (code.as_deref() == Some("remote_http_error"))
            .then(|| object.get("remote").and_then(serde_json::Value::as_object))
            .flatten()
            .map(|remote| PeerRefusal {
                url: remote
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                status: remote.get("status").and_then(serde_json::Value::as_u64),
                code: valid_code(remote.get("code")),
                body: remote
                    .get("body")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            });
        Some(Self {
            status,
            code,
            body,
            peer,
        })
    }

    /// The `details` of the `--json` error: the daemon's status, code and
    /// body, and the peer's own status, code and body when a peer refused.
    fn details(&self) -> serde_json::Value {
        let mut details = serde_json::json!({
            "http_status": self.status,
            "daemon_body": self.body,
        });
        if let Some(code) = &self.code {
            details["daemon_code"] = serde_json::Value::String(code.clone());
        }
        if let Some(peer) = &self.peer {
            details["peer"] = serde_json::json!({
                "url": peer.url,
                "status": peer.status,
                "code": peer.code,
                "body": peer.body,
            });
        }
        details
    }

    /// The text output's lines: the daemon's code, and the peer's refusal
    /// named as the peer's.
    fn context_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(peer) = &self.peer {
            let mut line = String::from("refused by the peer node");
            if let Some(url) = &peer.url {
                line.push_str(&format!(" at {url}"));
            }
            if let Some(status) = peer.status {
                line.push_str(&format!(": HTTP status {status}"));
            }
            if let Some(code) = &peer.code {
                line.push_str(&format!(", code {code}"));
            }
            lines.push(line);
        }
        if let Some(code) = &self.code {
            lines.push(format!("daemon code {code}"));
        }
        lines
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
    fn a_refusal_code_must_be_snake_case_and_not_a_cli_code() {
        assert!(CodedRefusal::new("init_host_check_refused", "m", "f", None).is_ok());
        for bad in ["", "Init", "a b", "a__b", "a_", "1a", "cli_internal", "a-b"] {
            assert!(CodedRefusal::new(bad, "m", "f", None).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_typed_refusal_keeps_its_code_under_context_lines_and_text_alone_codes_nothing() {
        let typed =
            anyhow::Error::new(crate::lifecycle_bundle_resign::ResignError::RegistryRootRequired)
                .context("resign the bundle")
                .context("load verified node config");
        let error =
            CliError::from_local_chain(None, typed.as_ref(), format!("{typed:#}"), fix::NODE);
        assert_eq!(error.code(), "bundle_resign_registry_root_required");
        assert!(error.to_string().starts_with("load verified node config:"));
        // A typed source that carries no fix of its own takes the command's.
        assert_eq!(error.diagnostic().fix(), Some(fix::NODE));
        // Message text that merely looks like a code is not one.
        let lookalike = anyhow::anyhow!("trust_node_identity_unavailable: only words");
        let error = CliError::from_local_chain(
            None,
            lookalike.as_ref(),
            format!("{lookalike:#}"),
            fix::NODE,
        );
        assert_eq!(error.code(), "cli_internal");
        assert_eq!(error.diagnostic().fix(), Some(fix::NODE));
        // An explicit carrier survives the same wrapping, its own fix and
        // details included.
        let carried = CodedRefusal::new(
            "x_refused",
            "m",
            "do the particular thing",
            Some(serde_json::json!({"k": 1})),
        )
        .unwrap();
        let wrapped = anyhow::Error::new(carried).context("outer");
        let error =
            CliError::from_local_chain(None, wrapped.as_ref(), format!("{wrapped:#}"), fix::NODE);
        assert_eq!(error.code(), "x_refused");
        assert_eq!(error.diagnostic().fix(), Some("do the particular thing"));
        let json = error.json_error();
        assert_eq!(json["error"]["fix"], "do the particular thing");
        assert_eq!(json["error"]["details"]["k"], 1);
    }

    /// Every variant answers with a code that is valid and, unless the
    /// variant carries its own, a `cli_*` code. An exhaustive match here makes
    /// a new variant fail to compile until it is classified.
    #[test]
    fn every_cli_error_variant_has_a_closed_code() {
        let refused =
            CodedRefusal::new("x_refused", "m", "f", Some(serde_json::json!({"k": 1}))).unwrap();
        let samples = vec![
            CliError::Config(CliConfigError::InvalidExecuteRef {
                path: "p".into(),
                item_ref: "r".into(),
                detail: "d".into(),
            }),
            CliError::Io(std::io::Error::other("io")),
            CliError::Local {
                detail: "d".into(),
                fix: "f".into(),
            },
            CliError::NodeState {
                state: NodeUnready::NotRunning,
                detail: "d".into(),
                fix: "f".into(),
            },
            CliError::Transport(CliTransportError::HttpError {
                status: 500,
                body: "b".into(),
            }),
            CliError::Dispatch(CliDispatchError::Transport(
                CliTransportError::DaemonJsonMissing { path: "p".into() },
            )),
            CliError::Reported { detail: "d".into() },
            CliError::ProjectResolution("p".into()),
            CliError::ProjectRequired("p".into()),
            CliError::ResultFetchLost {
                detail: "d".into(),
                fix: "f".into(),
            },
            CliError::CommandItemUnverified {
                item: "i".into(),
                reason: "r".into(),
            },
            CliError::CommandNeedsNode { item: "i".into() },
            CliError::CommandHandlerNotBuilt {
                item: "i".into(),
                handler: "h".into(),
            },
            CliError::CommandItemSettingMissing {
                item: "i".into(),
                setting: "s".into(),
            },
            CliError::CommandItemSettingInvalid {
                item: "i".into(),
                reason: "r".into(),
            },
            CliError::CommandItemNameDuplicate {
                item: "i".into(),
                files: vec!["a".into(), "b".into()],
            },
            CliError::CommandItemAvailabilityMissing { item: "i".into() },
            CliError::Refused(refused),
        ];
        for sample in &samples {
            let expected_own = match sample {
                CliError::Refused(_)
                | CliError::ResultFetchLost { .. }
                | CliError::CommandItemUnverified { .. }
                | CliError::CommandNeedsNode { .. }
                | CliError::CommandHandlerNotBuilt { .. }
                | CliError::CommandItemSettingMissing { .. }
                | CliError::CommandItemSettingInvalid { .. }
                | CliError::CommandItemNameDuplicate { .. }
                | CliError::CommandItemAvailabilityMissing { .. } => true,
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
            // Every failure's --json object names the diagnostic's own fix.
            let json = sample.json_error();
            assert_eq!(
                json["error"]["fix"].as_str(),
                sample.diagnostic().fix(),
                "{code}"
            );
            assert!(
                !json["error"]["fix"].as_str().unwrap_or_default().is_empty(),
                "{code}"
            );
        }
        let json = samples.last().unwrap().json_error();
        assert_eq!(json["error"]["code"], "x_refused");
        assert_eq!(json["error"]["fix"], "f");
        assert_eq!(json["error"]["details"]["k"], 1);
    }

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
    fn every_signer_standing_refusal_prints_its_code_in_the_cli_output() {
        for refusal in ryeos_engine::trust::TrustError::signer_standing_samples() {
            let code = refusal.code();
            let status = refusal.signer_standing_status();
            let error = CliError::Transport(CliTransportError::HttpError {
                status,
                body: serde_json::json!({"code": code, "error": refusal.to_string()}).to_string(),
            });
            assert_eq!(error.json_error()["error"]["details"]["daemon_code"], code);
            assert_eq!(
                error.diagnostic().context,
                [
                    format!("HTTP status {status}"),
                    format!("daemon code {code}")
                ]
            );
            assert!(error.to_string().contains(&format!("\"code\":\"{code}\"")));
        }
    }

    #[test]
    fn a_daemon_refusal_shows_its_typed_code_and_body() {
        let error = CliError::Transport(CliTransportError::HttpError {
            status: 403,
            body: r#"{"code":"capability_missing","error":"no grant"}"#.to_owned(),
        });
        let json = error.json_error();
        assert_eq!(json["error"]["code"], "cli_daemon_request_failed");
        assert_eq!(json["error"]["details"]["http_status"], 403);
        assert_eq!(
            json["error"]["details"]["daemon_code"],
            "capability_missing"
        );
        assert_eq!(json["error"]["details"]["daemon_body"]["error"], "no grant");
        assert!(json["error"]["details"].get("peer").is_none());
        let diagnostic = error.diagnostic();
        assert_eq!(
            diagnostic.context,
            ["HTTP status 403", "daemon code capability_missing"]
        );
        // The exit status is the transport's for that HTTP status.
        assert_eq!(error.exit_code(), crate::exit::EX_NOPERM);
        // A body that is not a JSON object adds nothing.
        let plain = CliError::Transport(CliTransportError::HttpError {
            status: 502,
            body: "bad gateway".to_owned(),
        });
        assert!(plain.json_error()["error"].get("details").is_none());
    }

    #[test]
    fn a_peer_refusal_is_shown_as_the_peers() {
        let body = serde_json::json!({
            "code": "remote_http_error",
            "error": "pull: remote node returned HTTP 403",
            "remote": {
                "method": "POST",
                "url": "https://peer.example/execute",
                "status": 403,
                "body": {"code": "peer_scope_missing"},
                "code": "peer_scope_missing"
            },
            "retryable": false
        });
        let error = CliError::Transport(CliTransportError::HttpError {
            status: 502,
            body: body.to_string(),
        });
        let json = error.json_error();
        let peer = &json["error"]["details"]["peer"];
        assert_eq!(json["error"]["details"]["daemon_code"], "remote_http_error");
        assert_eq!(peer["status"], 403);
        assert_eq!(peer["code"], "peer_scope_missing");
        assert_eq!(peer["url"], "https://peer.example/execute");
        let context = error.diagnostic().context;
        assert_eq!(
            context[1],
            "refused by the peer node at https://peer.example/execute: HTTP status 403, code peer_scope_missing"
        );
        assert_eq!(context[2], "daemon code remote_http_error");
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
