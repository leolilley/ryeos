//! The backend kind of a launch, stamped into the chain at birth.
//!
//! The `thread_created` event of a launched thread carries the launch driver
//! the launch chose (`managed_runtime`, `direct_item_executor` or
//! `in_process_handler`), fixed when the thread was born. A thread born
//! without a launch (a recorded service thread, a trace branch) stamps
//! nothing. Like the owner stamp, the key is a field of the event payload and
//! never of the thread snapshot, so no snapshot version moves.

use std::fmt;

use serde_json::Value;

use crate::objects::ExecutionLaunchDriver;

/// The payload key that holds the launch driver, in its snake_case name.
pub const BACKEND_KIND_PAYLOAD_KEY: &str = "backend_kind";

/// Why a payload's backend kind is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendStampError {
    /// The payload is not a JSON object.
    NotAnObject,
    /// The stamp is present and is not a launch driver name.
    Malformed(String),
    /// A different backend kind is already stamped.
    Conflict,
}

impl fmt::Display for BackendStampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnObject => write!(f, "backend_stamp_payload_not_an_object"),
            Self::Malformed(why) => write!(f, "backend_stamp_malformed: {why}"),
            Self::Conflict => write!(f, "backend_stamp_conflict: a different kind is stamped"),
        }
    }
}

impl std::error::Error for BackendStampError {}

/// Stamp `kind` into a `thread_created` payload. Stamping the same kind twice
/// is a no-op; a different kind is refused.
pub fn stamp(payload: &mut Value, kind: ExecutionLaunchDriver) -> Result<(), BackendStampError> {
    let map = payload
        .as_object_mut()
        .ok_or(BackendStampError::NotAnObject)?;
    let value = serde_json::to_value(kind)
        .map_err(|error| BackendStampError::Malformed(error.to_string()))?;
    match map.get(BACKEND_KIND_PAYLOAD_KEY) {
        Some(existing) if existing != &value => Err(BackendStampError::Conflict),
        _ => {
            map.insert(BACKEND_KIND_PAYLOAD_KEY.to_owned(), value);
            Ok(())
        }
    }
}

/// The stamped backend kind, or None for a thread born without a launch.
pub fn read(payload: &Value) -> Result<Option<ExecutionLaunchDriver>, BackendStampError> {
    match payload.get(BACKEND_KIND_PAYLOAD_KEY) {
        None => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|error| BackendStampError::Malformed(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_stamped_kind_reads_back_and_an_unstamped_payload_reads_as_none() {
        let mut payload = json!({"kind": "directive"});
        assert_eq!(read(&payload), Ok(None));
        stamp(&mut payload, ExecutionLaunchDriver::ManagedRuntime).unwrap();
        assert_eq!(payload["backend_kind"], "managed_runtime");
        assert_eq!(
            read(&payload),
            Ok(Some(ExecutionLaunchDriver::ManagedRuntime))
        );
    }

    #[test]
    fn stamping_twice_is_a_no_op_and_a_different_kind_is_a_conflict() {
        let mut payload = json!({});
        stamp(&mut payload, ExecutionLaunchDriver::InProcessHandler).unwrap();
        stamp(&mut payload, ExecutionLaunchDriver::InProcessHandler).unwrap();
        assert_eq!(
            stamp(&mut payload, ExecutionLaunchDriver::DirectItemExecutor),
            Err(BackendStampError::Conflict)
        );
    }

    #[test]
    fn an_unknown_name_is_refused_and_only_an_object_can_be_stamped() {
        assert!(matches!(
            read(&json!({"backend_kind": "container"})),
            Err(BackendStampError::Malformed(_))
        ));
        let mut payload = json!([1]);
        assert_eq!(
            stamp(&mut payload, ExecutionLaunchDriver::ManagedRuntime),
            Err(BackendStampError::NotAnObject)
        );
    }
}
