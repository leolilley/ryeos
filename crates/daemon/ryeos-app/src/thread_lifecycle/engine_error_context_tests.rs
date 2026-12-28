//! A launch-command refusal met while a run plans keeps its type under the
//! label, so dispatch answers with its code.

use ryeos_engine::error::{CommandCaptureStep, EngineError, ExecutableNotPinnedReason};

fn typed(error: &anyhow::Error) -> Option<&EngineError> {
    error
        .chain()
        .find_map(|link| link.downcast_ref::<EngineError>())
}

#[test]
fn a_capture_refusal_keeps_its_step_under_the_label() {
    let error = super::engine_error_in_context(
        "capture direct executable identity",
        EngineError::CommandNotCaptured {
            step: CommandCaptureStep::Read,
            detail: "over the per-file limit".to_owned(),
        },
    );
    assert!(
        matches!(
            typed(&error),
            Some(EngineError::CommandNotCaptured {
                step: CommandCaptureStep::Read,
                ..
            })
        ),
        "{error:#}"
    );
    assert!(format!("{error:#}").starts_with("capture direct executable identity: "));
}

#[test]
fn an_unpinned_executable_keeps_its_reason_under_the_label() {
    let error = super::engine_error_in_context(
        "capture direct executable identity",
        EngineError::ExecutableNotPinned {
            reason: ExecutableNotPinnedReason::NoVerifiedIdentity,
            detail: "node code".to_owned(),
        },
    );
    assert!(
        matches!(typed(&error), Some(EngineError::ExecutableNotPinned { .. })),
        "{error:#}"
    );
}
