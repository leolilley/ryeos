//! The operator-correctable launch-preparation refusals whose code a failed
//! thread, and the scheduled fire that started it, keep in place of the class
//! `launch_preparation_failed`.
//!
//! The set is closed. Each code is a fixed token with no payload: no path,
//! item ref, hash, binding id, field value, signer, host name or count rides
//! with it, so it is safe to show to the thread's owner. It names only a cure
//! the caller already received in full in the launch response; the detail
//! stays in the daemon log and the operator's diagnostics record. A code is
//! chosen only by a typed downcast of the error chain and is always a static
//! string, never text carried by the error. Adding a refusal here changes
//! what an owner reads on its own thread, and the pin and disclosure tests
//! fail until it is reviewed.

use ryeos_app::external_content_admission::{
    ExternalContentBindingUnavailable, ExternalContentProjectIdentityAbsent,
};
use ryeos_engine::execution_contract::{
    LIVE_PROJECT_UNAVAILABLE_CODE, LiveProjectUnavailableToSourcedRuntime,
};
use ryeos_state::{LargeObjectQuarantined, LargeObjectReferenceRefused, ReferenceRefusalCode};

/// The code a refused launch with no operator binding for its content keeps.
pub const EXTERNAL_CONTENT_BINDING_UNAVAILABLE_CODE: &str = "external_content_binding_unavailable";

/// The code a launch whose content scrub quarantined keeps.
pub const LARGE_OBJECT_QUARANTINED_CODE: &str = "large_object_quarantined";

/// The class every launch-preparation failure outside the set keeps.
pub const LAUNCH_PREPARATION_FAILED_CODE: &str = "launch_preparation_failed";

/// One refusal of the closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchPreparationRefusal {
    ExternalContentBindingUnavailable,
    ExternalContentProjectIdentityAbsent,
    LargeObjectQuarantined,
    LiveProjectUnavailableToSourcedRuntime,
    LargeObjectReference(ReferenceRefusalCode),
}

impl LaunchPreparationRefusal {
    /// Every refusal of the set, each reference code included.
    pub const ALL: [Self; 9] = [
        Self::ExternalContentBindingUnavailable,
        Self::ExternalContentProjectIdentityAbsent,
        Self::LargeObjectQuarantined,
        Self::LiveProjectUnavailableToSourcedRuntime,
        Self::LargeObjectReference(ReferenceRefusalCode::RootsUnavailable),
        Self::LargeObjectReference(ReferenceRefusalCode::RootUnproven),
        Self::LargeObjectReference(ReferenceRefusalCode::RootChanged),
        Self::LargeObjectReference(ReferenceRefusalCode::FileChanged),
        Self::LargeObjectReference(ReferenceRefusalCode::Quarantined),
    ];

    /// The refusal of the set anywhere in `error`'s chain, by typed downcast
    /// only, in the order the launch response classifies them. A content
    /// binding refusal already projected into the launch response is found by
    /// the typed refusal it carries.
    pub fn of(error: &anyhow::Error) -> Option<Self> {
        error.chain().find_map(|cause| {
            if let Some(refusal) = cause
                .downcast_ref::<crate::dispatch_error::DispatchError>()
                .and_then(Self::of_dispatch)
            {
                Some(refusal)
            } else if cause.is::<ExternalContentProjectIdentityAbsent>() {
                Some(Self::ExternalContentProjectIdentityAbsent)
            } else if cause.is::<ExternalContentBindingUnavailable>() {
                Some(Self::ExternalContentBindingUnavailable)
            } else if cause.is::<LiveProjectUnavailableToSourcedRuntime>() {
                Some(Self::LiveProjectUnavailableToSourcedRuntime)
            } else if let Some(refused) = cause.downcast_ref::<LargeObjectReferenceRefused>() {
                Some(Self::LargeObjectReference(refused.code))
            } else if cause.is::<LargeObjectQuarantined>() {
                Some(Self::LargeObjectQuarantined)
            } else {
                None
            }
        })
    }

    /// The refusal a dispatch error already is, by the typed refusal it
    /// carries.
    pub fn of_dispatch(error: &crate::dispatch_error::DispatchError) -> Option<Self> {
        match error.public_error() {
            crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
                refusal, ..
            } => Some(*refusal),
            _ => None,
        }
    }

    /// The fixed token this refusal keeps on the thread and the fire.
    pub fn code(self) -> &'static str {
        match self {
            Self::ExternalContentBindingUnavailable => EXTERNAL_CONTENT_BINDING_UNAVAILABLE_CODE,
            Self::ExternalContentProjectIdentityAbsent => {
                ExternalContentProjectIdentityAbsent::CODE
            }
            Self::LargeObjectQuarantined => LARGE_OBJECT_QUARANTINED_CODE,
            Self::LiveProjectUnavailableToSourcedRuntime => LIVE_PROJECT_UNAVAILABLE_CODE,
            Self::LargeObjectReference(code) => code.as_str(),
        }
    }

    /// The code a failed launch keeps: the refusal's own when `error` is one
    /// of the set, otherwise the class `launch_preparation_failed`.
    pub fn retained_code(error: &anyhow::Error) -> &'static str {
        Self::of(error).map_or(LAUNCH_PREPARATION_FAILED_CODE, Self::code)
    }
}

/// A new reference refusal code fails to compile here until it is added to
/// [`LaunchPreparationRefusal::ALL`] and reviewed.
#[allow(dead_code)]
fn every_reference_code_is_in_the_set(code: ReferenceRefusalCode) {
    match code {
        ReferenceRefusalCode::RootsUnavailable
        | ReferenceRefusalCode::RootUnproven
        | ReferenceRefusalCode::RootChanged
        | ReferenceRefusalCode::FileChanged
        | ReferenceRefusalCode::Quarantined => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_set_is_exactly_the_reviewed_nine_codes() {
        let codes: Vec<&str> = LaunchPreparationRefusal::ALL
            .iter()
            .map(|refusal| refusal.code())
            .collect();
        assert_eq!(
            codes,
            [
                "external_content_binding_unavailable",
                "external_content_project_identity_absent",
                "large_object_quarantined",
                "live_project_unavailable_to_sourced_runtime",
                "reference_roots_unavailable",
                "reference_root_unproven",
                "reference_root_changed",
                "reference_file_changed",
                "reference_quarantined",
            ]
        );
    }

    #[tokio::test]
    async fn a_binding_refusal_keeps_its_typed_refusal_through_the_launch_handoff() {
        let refused = crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
            refusal: LaunchPreparationRefusal::ExternalContentBindingUnavailable,
            message: "no active operator binding".to_owned(),
            binding: None,
        };
        let (handoff, ready) = crate::execution::launch::LaunchHandoff::channel();
        handoff.publish_dispatch_failure(&refused);
        let failure = ready.await.unwrap().unwrap_err();
        assert_eq!(
            failure.refusal,
            Some(LaunchPreparationRefusal::ExternalContentBindingUnavailable)
        );
        let other = crate::dispatch_error::DispatchError::NotFound;
        let (handoff, ready) = crate::execution::launch::LaunchHandoff::channel();
        handoff.publish_dispatch_failure(&other);
        assert_eq!(ready.await.unwrap().unwrap_err().refusal, None);
    }

    #[test]
    fn a_refusal_is_found_through_context_and_anything_else_keeps_the_class() {
        let absent = anyhow::Error::new(ExternalContentProjectIdentityAbsent {
            consumer_ref: "tool:private/consumer".into(),
            reason: ryeos_state::project_identity::LogicalProjectAbsence::NotStated,
        })
        .context("prepare process inputs");
        assert_eq!(
            LaunchPreparationRefusal::retained_code(&absent),
            "external_content_project_identity_absent"
        );
        let reference = anyhow::Error::new(LargeObjectReferenceRefused {
            file_sha256: "a".repeat(64),
            code: ReferenceRefusalCode::RootChanged,
            detail: "/private/path/that/must/not/leak".into(),
        })
        .context("materialize");
        assert_eq!(
            LaunchPreparationRefusal::retained_code(&reference),
            "reference_root_changed"
        );
        // Text that merely names a code is not a refusal of the set.
        let text = anyhow::anyhow!("external_content_binding_unavailable: looks typed");
        assert_eq!(
            LaunchPreparationRefusal::retained_code(&text),
            "launch_preparation_failed"
        );
    }
}
