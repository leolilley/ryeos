//! The workload profile a handed-off session ran under, read from the sealed
//! capsule and never from the installed worker item or the caller.

use crate::handler_error::{HandlerError, typed_refusal};
use ryeos_state::objects::AdmittedPersistentSessionCapsule;

/// The launch has no sealed structured-session profile: it cannot be handed off.
pub const WORKLOAD_NOT_HANDOFFABLE: &str = "worker_handoff_workload_not_handoffable";

/// The structured session's capsule carries no workload profile id (its item
/// was not a worker), so there is no profile to hand off under.
pub const WORKLOAD_PROFILE_ABSENT: &str = "worker_handoff_workload_profile_absent";

/// One capsule's facts that decide a handoff: whether it sealed a
/// structured-session profile, and the workload profile id it sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsuleHandoffFacts {
    pub has_structured_session_profile: bool,
    pub workload_profile_id: Option<String>,
}

impl From<&AdmittedPersistentSessionCapsule> for CapsuleHandoffFacts {
    fn from(capsule: &AdmittedPersistentSessionCapsule) -> Self {
        Self {
            has_structured_session_profile: capsule.structured_session_profile.is_some(),
            workload_profile_id: capsule.workload_profile_id.clone(),
        }
    }
}

/// The workload profile id a launch's handoff runs under: the id sealed on the
/// one capsule that holds a structured-session profile. A launch with none is
/// refused typed before any record is written, and so is a capsule whose id is
/// null; neither is encoded as a default.
pub fn handoff_workload_profile_id(
    capsules: impl IntoIterator<Item = CapsuleHandoffFacts>,
) -> Result<String, HandlerError> {
    let mut structured = capsules
        .into_iter()
        .filter(|capsule| capsule.has_structured_session_profile);
    let (Some(capsule), None) = (structured.next(), structured.next()) else {
        return Err(typed_refusal(
            WORKLOAD_NOT_HANDOFFABLE,
            409,
            "the launch does not hold exactly one sealed structured-session profile, so its \
             workload cannot be handed off",
        ));
    };
    capsule.workload_profile_id.ok_or_else(|| {
        typed_refusal(
            WORKLOAD_PROFILE_ABSENT,
            409,
            "the structured session's capsule carries no workload profile id, so there is no \
             profile to hand off under",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(has_profile: bool, id: Option<&str>) -> CapsuleHandoffFacts {
        CapsuleHandoffFacts {
            has_structured_session_profile: has_profile,
            workload_profile_id: id.map(str::to_owned),
        }
    }

    fn code(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, .. } => code,
            other => panic!("not a typed refusal: {other:?}"),
        }
    }

    #[test]
    fn the_id_comes_from_the_capsule_that_holds_the_structured_profile() {
        let id = handoff_workload_profile_id([
            facts(false, Some("worker:other/portable")),
            facts(true, Some("worker:claude-code/portable")),
        ])
        .unwrap();
        assert_eq!(id, "worker:claude-code/portable");
    }

    #[test]
    fn a_launch_with_no_structured_profile_is_refused_even_when_it_carries_an_id() {
        let error =
            handoff_workload_profile_id([facts(false, Some("worker:local-inference/persistent"))])
                .unwrap_err();
        assert_eq!(code(error), WORKLOAD_NOT_HANDOFFABLE);
        let error = handoff_workload_profile_id([]).unwrap_err();
        assert_eq!(code(error), WORKLOAD_NOT_HANDOFFABLE);
    }

    #[test]
    fn two_structured_capsules_are_refused_not_chosen_between() {
        let error = handoff_workload_profile_id([facts(true, Some("a")), facts(true, Some("b"))])
            .unwrap_err();
        assert_eq!(code(error), WORKLOAD_NOT_HANDOFFABLE);
    }

    #[test]
    fn a_structured_capsule_with_a_null_id_is_refused_with_its_own_code() {
        let error = handoff_workload_profile_id([facts(true, None)]).unwrap_err();
        assert_eq!(code(error), WORKLOAD_PROFILE_ABSENT);
    }
}
