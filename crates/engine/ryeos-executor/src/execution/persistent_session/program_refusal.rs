//! A worker item whose program is missing is refused at admission.
//!
//! Admission captures the executable a worker item names. When the bundle no
//! longer holds that file the engine answers `BinNotFound`; left unclassified
//! it surfaced as an internal error when the worker launched. The refusal here
//! is typed and names the item and the path, so the caller can tell a missing
//! program from a fault in the node. The match is on the engine's typed error
//! found in the cause chain, never on message text.

use ryeos_engine::error::EngineError;

use crate::dispatch_error::DispatchError;

/// The stable code of a launch refused because the worker's program is absent.
pub(crate) const WORKER_PROGRAM_MISSING_CODE: &str = "worker_program_missing";

/// The worker item whose dependency is being admitted. It rides on the error
/// chain as context so the refusal can name the item.
#[derive(Debug)]
pub(super) struct AdmittingWorkerItem(pub(super) String);

impl std::fmt::Display for AdmittingWorkerItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "worker item `{}`", self.0)
    }
}

pub(super) fn classify_unrunnable_program(error: &anyhow::Error) -> Option<DispatchError> {
    let unrunnable = error.downcast_ref::<super::program_check::ProgramUnrunnable>()?;
    let item = error.downcast_ref::<AdmittingWorkerItem>()?.0.as_str();
    Some(DispatchError::LaunchResourceNotFound {
        code: super::program_check::WORKER_PROGRAM_UNRUNNABLE_CODE.to_owned(),
        message: format!("worker item `{item}`: {unrunnable}"),
        binding: Some(item.to_owned()),
    })
}

pub(super) fn classify_missing_program(error: &anyhow::Error) -> Option<DispatchError> {
    let (bin, searched) =
        error
            .chain()
            .find_map(|cause| match cause.downcast_ref::<EngineError>()? {
                EngineError::BinNotFound { bin, searched } => Some((bin, searched)),
                _ => None,
            })?;
    // Without the item recorded on the error the refusal would name none, so
    // it stays unclassified rather than carry an invented binding.
    let item = error.downcast_ref::<AdmittingWorkerItem>()?.0.as_str();
    Some(DispatchError::LaunchResourceNotFound {
        code: WORKER_PROGRAM_MISSING_CODE.to_owned(),
        message: format!(
            "worker item `{item}` names program `{bin}`, which is not present (searched {searched})"
        ),
        binding: Some(item.to_owned()),
    })
}
