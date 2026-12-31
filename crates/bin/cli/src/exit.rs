//! The CLI's exit statuses. A program embedding `ryeos` branches on these, so
//! an existing value never changes meaning; the shipped CLI reference lists
//! them.

use crate::error::{CliDispatchError, CliError, CliTransportError, NodeUnready};

pub const EX_USAGE: i32 = 64;
/// The node is initialized and not running.
pub const EX_UNAVAILABLE: i32 = 69;
pub const EX_SOFTWARE: i32 = 70;
pub const EX_TEMPFAIL: i32 = 75;
/// A streamed run finished and the read of its final result then failed. The
/// run is not to be repeated: read its record.
pub const EX_PROTOCOL: i32 = 76;
/// The node refused the caller (HTTP 401 or 403).
pub const EX_NOPERM: i32 = 77;
pub const EX_CONFIG: i32 = 78;

impl CliError {
    pub fn exit_code(&self) -> i32 {
        match self {
            CliError::Config(_) => EX_CONFIG,
            CliError::Dispatch(d) => d.exit_code(),
            CliError::Transport(t) => transport_exit_code(t),
            CliError::Io(_) => EX_SOFTWARE,
            CliError::Local { .. } | CliError::Refused(_) => 1,
            CliError::NodeState { state, .. } => node_state_exit_code(*state),
            CliError::Reported { .. } => 1,
            CliError::ResultFetchLost { .. } => EX_PROTOCOL,
            CliError::ProjectResolution(_) | CliError::ProjectRequired(_) => EX_USAGE,
            CliError::CommandItemUnverified { .. } => EX_CONFIG,
            CliError::CommandNeedsNode { .. } | CliError::CommandHandlerNotBuilt { .. } => {
                EX_CONFIG
            }
            CliError::CommandItemSettingMissing { .. }
            | CliError::CommandItemSettingInvalid { .. }
            | CliError::CommandItemNameDuplicate { .. }
            | CliError::CommandItemAvailabilityMissing { .. } => EX_CONFIG,
        }
    }
}

impl CliDispatchError {
    pub fn exit_code(&self) -> i32 {
        match self {
            CliDispatchError::Transport(t) => transport_exit_code(t),
            CliDispatchError::Config(_) => EX_CONFIG,
        }
    }
}

fn node_state_exit_code(state: NodeUnready) -> i32 {
    match state {
        NodeUnready::NotInitialized => EX_CONFIG,
        NodeUnready::NotRunning => EX_UNAVAILABLE,
        NodeUnready::Starting | NodeUnready::Unresponsive => EX_TEMPFAIL,
    }
}

/// Exit code for a transport failure. The transport error type belongs to the
/// shared client transport; its process exit policy stays with the CLI.
pub fn transport_exit_code(error: &CliTransportError) -> i32 {
    match error {
        CliTransportError::DaemonJsonMissing { .. } => EX_TEMPFAIL,
        CliTransportError::DaemonJsonMalformed { .. } => EX_CONFIG,
        CliTransportError::Unreachable { .. } => EX_TEMPFAIL,
        CliTransportError::HttpError { status, .. } => match status {
            401 | 403 => EX_NOPERM,
            429 | 502 | 503 | 504 => EX_TEMPFAIL,
            _ => 1,
        },
        CliTransportError::BodyDecode { .. } => EX_SOFTWARE,
        CliTransportError::SigningKeyMissing { .. } => EX_TEMPFAIL,
        CliTransportError::SigningKeyUnloadable { .. } => EX_CONFIG,
        CliTransportError::ClientKeyUnreadable { .. } => EX_CONFIG,
        CliTransportError::AudienceDiscoveryFailed { .. } => EX_TEMPFAIL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_states_have_their_own_exit_statuses() {
        for (state, code) in [
            (NodeUnready::NotInitialized, 78),
            (NodeUnready::NotRunning, 69),
            (NodeUnready::Starting, 75),
            (NodeUnready::Unresponsive, 75),
        ] {
            let error = CliError::NodeState {
                state,
                detail: String::new(),
                fix: String::new(),
            };
            assert_eq!(error.exit_code(), code, "{state:?}");
        }
    }

    #[test]
    fn a_lost_final_result_read_has_its_own_status_apart_from_retry() {
        let error = CliError::ResultFetchLost {
            detail: String::new(),
            fix: String::new(),
        };
        assert_eq!(error.exit_code(), 76);
        assert_ne!(error.exit_code(), EX_TEMPFAIL);
        assert_eq!(error.code(), "result_fetch_lost");
    }

    #[test]
    fn http_statuses_separate_refusal_and_retry_from_other_failures() {
        for (status, code) in [
            (400, 1),
            (401, 77),
            (403, 77),
            (404, 1),
            (409, 1),
            (429, 75),
            (500, 1),
            (502, 75),
            (503, 75),
            (504, 75),
        ] {
            let error = CliTransportError::HttpError {
                status,
                body: String::new(),
            };
            assert_eq!(transport_exit_code(&error), code, "HTTP {status}");
        }
    }
}
