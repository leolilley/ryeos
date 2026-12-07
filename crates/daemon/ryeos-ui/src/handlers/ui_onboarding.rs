//! The first-run onboarding step of the calling principal.
//!
//! The steps and their order are the view list of the signed onboarding
//! Surface; this module holds none of them. The marker is one optional section
//! of the caller's own principal UI config, and its absence means no
//! onboarding. Advancing it changes that section and nothing else.

use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, parse_request};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

const ONBOARDING_SURFACE_REF: &str = "surface:ryeos/ui/onboarding";
const SURFACE_KIND: &str = "surface";
/// The target that finishes onboarding from its last step.
pub const COMPLETE: &str = "complete";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OnboardingMarker {
    /// The step the principal is on; the last step once completed.
    pub step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvanceRequest {
    to: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvanceRefusal {
    UnknownStep,
    /// The target is past a step not yet reached.
    SkippedStep,
    /// Onboarding is finished; no step can be entered again.
    Completed,
}

impl AdvanceRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownStep => "onboarding_unknown_step",
            Self::SkippedStep => "onboarding_step_skipped",
            Self::Completed => "onboarding_completed",
        }
    }

    fn into_error(self, to: &str) -> HandlerError {
        let message = match self {
            Self::UnknownStep => format!("`{to}` is not an onboarding step"),
            Self::SkippedStep => format!("`{to}` is past a step not yet reached"),
            Self::Completed => "onboarding is already completed".to_string(),
        };
        HandlerError::Structured {
            code: self.code().into(),
            status: 409,
            body: json!({ "code": self.code(), "error": message }),
        }
    }
}

/// The marker after moving to `to`. A step may be entered again or left for an
/// earlier one until completion; forward movement is one step at a time. With
/// no marker, or one naming a step the Surface no longer has, only the first
/// step can be entered.
pub fn advance_marker(
    steps: &[String],
    current: Option<&OnboardingMarker>,
    to: &str,
    now: &str,
) -> std::result::Result<OnboardingMarker, AdvanceRefusal> {
    let target = if to == COMPLETE {
        steps.len()
    } else {
        steps
            .iter()
            .position(|step| step == to)
            .ok_or(AdvanceRefusal::UnknownStep)?
    };
    if let Some(marker) = current
        && marker.completed_at.is_some()
    {
        // Finishing twice is the same act; the first completion time stands.
        return if to == COMPLETE {
            Ok(marker.clone())
        } else {
            Err(AdvanceRefusal::Completed)
        };
    }
    let reached = current.and_then(|marker| steps.iter().position(|step| *step == marker.step));
    let furthest = reached.map_or(0, |index| index + 1);
    if target > furthest || steps.is_empty() {
        return Err(AdvanceRefusal::SkippedStep);
    }
    Ok(match steps.get(target) {
        Some(step) => OnboardingMarker {
            step: step.clone(),
            completed_at: None,
        },
        None => OnboardingMarker {
            step: steps[steps.len() - 1].clone(),
            completed_at: Some(now.to_string()),
        },
    })
}

/// The view refs of the composed Surface's library, in its order.
fn steps_of(surface: &Value) -> Vec<String> {
    surface
        .get("library")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|group| group.get("views").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

/// The steps of the installed, trusted onboarding Surface. Resolved with no
/// project, so no project can add, drop or reorder one.
pub(super) fn installed_steps(state: &AppState) -> Result<Vec<String>> {
    use ryeos_engine::contracts::{
        LogicalProject, LogicalProjectAbsence, SubjectResolutionAuthority,
    };
    use ryeos_engine::engine::EffectiveItemRequest;

    let unavailable = |detail: String| {
        HandlerError::Internal(format!("{ONBOARDING_SURFACE_REF} is unavailable: {detail}"))
    };
    let item_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(ONBOARDING_SURFACE_REF)
        .map_err(|error| unavailable(error.to_string()))?;
    let item = state.engine.with_checked_bundle_generation(|generation| {
        generation.effective_item(EffectiveItemRequest {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            expected_kind: Some(SURFACE_KIND.to_string()),
            item_ref,
            project_root: None,
            subject_resolution_authority: SubjectResolutionAuthority::for_live_project_root(None),
        })
    })?;
    if !item.trusted {
        return Err(unavailable("it is not trusted".to_string()).into());
    }
    let steps = steps_of(&item.composed_value);
    if steps.is_empty() {
        return Err(unavailable("it names no step".to_string()).into());
    }
    Ok(steps)
}

pub async fn handle_onboarding_advance(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let request: AdvanceRequest = parse_request(params)?;
    let steps = installed_steps(&state)?;
    let marker = super::ui_projects::update_onboarding(&ctx, &state, |current| {
        advance_marker(&steps, current, &request.to, &lillux::time::iso8601_now())
            .map_err(|refusal| refusal.into_error(&request.to).into())
    })
    .await?;
    Ok(json!({ "onboarding": marker }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/onboarding/advance",
    endpoint: "ui.ryeos.onboarding.advance",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.ui/ryeos-ui/onboarding/advance"],
    handler: |params, ctx, state| {
        Box::pin(async move { handle_onboarding_advance(params, ctx, state).await })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn steps() -> Vec<String> {
        ["view:a", "view:b", "view:c"].map(str::to_string).to_vec()
    }

    fn on(step: &str) -> OnboardingMarker {
        OnboardingMarker {
            step: step.to_string(),
            completed_at: None,
        }
    }

    fn go(
        current: Option<&OnboardingMarker>,
        to: &str,
    ) -> Result<OnboardingMarker, AdvanceRefusal> {
        advance_marker(&steps(), current, to, "now")
    }

    #[test]
    fn moves_forward_one_step_and_back_freely_before_completion() {
        assert_eq!(go(None, "view:a"), Ok(on("view:a")));
        assert_eq!(go(Some(&on("view:a")), "view:b"), Ok(on("view:b")));
        assert_eq!(go(Some(&on("view:b")), "view:b"), Ok(on("view:b")));
        assert_eq!(go(Some(&on("view:c")), "view:a"), Ok(on("view:a")));
    }

    #[test]
    fn completes_only_from_the_last_step() {
        let done = go(Some(&on("view:c")), COMPLETE).unwrap();
        assert_eq!(done.step, "view:c");
        assert_eq!(done.completed_at.as_deref(), Some("now"));
        assert_eq!(
            go(Some(&on("view:b")), COMPLETE),
            Err(AdvanceRefusal::SkippedStep)
        );
        assert_eq!(
            advance_marker(&steps(), Some(&done), COMPLETE, "later"),
            Ok(done.clone())
        );
        assert_eq!(go(Some(&done), "view:a"), Err(AdvanceRefusal::Completed));
    }

    #[test]
    fn refuses_unknown_and_skipped_steps() {
        assert_eq!(
            go(Some(&on("view:a")), "view:z"),
            Err(AdvanceRefusal::UnknownStep)
        );
        assert_eq!(
            go(Some(&on("view:a")), "view:c"),
            Err(AdvanceRefusal::SkippedStep)
        );
        assert_eq!(go(None, "view:b"), Err(AdvanceRefusal::SkippedStep));
        // A marker left on a step the Surface no longer names starts over.
        assert_eq!(go(Some(&on("view:gone")), "view:a"), Ok(on("view:a")));
        assert_eq!(
            go(Some(&on("view:gone")), "view:b"),
            Err(AdvanceRefusal::SkippedStep)
        );
        assert_eq!(
            advance_marker(&[], None, COMPLETE, "now"),
            Err(AdvanceRefusal::SkippedStep)
        );
    }

    #[test]
    fn steps_are_the_library_views_in_order() {
        let surface = json!({"library": [
            {"group": "Start", "views": ["view:a", "view:b"]},
            {"group": "Then", "views": ["view:c"]},
        ]});
        assert_eq!(steps_of(&surface), steps());
        assert!(steps_of(&json!({})).is_empty());
    }
}
