//! A member's presentation root is held to the Surfaces its class admits.
//!
//! A shared presentation is a `config:` item, not a Surface, so the
//! per-Surface check does not judge it. Its own signed ceiling (the sources
//! and affordances its dialogs may bind) is judged here for a seat key that is
//! not the node's operator: every pattern it names must be covered by the
//! union of the ceilings of the Surfaces the key's membership class names,
//! lane for lane. The check runs at mint, on the whole root ceiling, and on
//! every dispatch to the root attachment, on the service it reaches. No
//! policy field is involved: the class's `surfaces` are the only input.

use anyhow::Result;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_client_base::surface::SurfaceCapabilitySpec;
use ryeos_state::capability::{grant_matches, pattern_covers};

use crate::session_surface_policy::{admitted_class_surfaces, refused};

const SERVICE_PREFIX: &str = "ryeos.execute.service.";
const SERVICE_REF_PREFIX: &str = "service:";

/// Which lane of a ceiling a call reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeilingLane {
    Sources,
    Affordances,
}

/// Refuse unless every pattern of `root` is covered by the union of the
/// ceilings of the Surfaces the seat key's class names. `root_ref` is the
/// presentation root. The admitted operator is not judged.
pub fn require_root_ceiling_covered(
    state: &AppState,
    ctx: &HandlerContext,
    principal_id: &str,
    root_ref: &str,
    root: &SurfaceCapabilitySpec,
) -> Result<()> {
    let Some((class_id, surfaces)) = class_ceiling(state, ctx, principal_id, root_ref)? else {
        return Ok(());
    };
    for (lane, patterns, union) in [
        (CeilingLane::Sources, &root.sources, &surfaces.sources),
        (
            CeilingLane::Affordances,
            &root.affordances,
            &surfaces.affordances,
        ),
    ] {
        if let Some(uncovered) = patterns
            .iter()
            .find(|pattern| !union.iter().any(|parent| pattern_covers(parent, pattern)))
        {
            return Err(uncovered_refusal(root_ref, &class_id, lane, uncovered));
        }
    }
    Ok(())
}

/// Refuse unless the service `target_ref` a call on the presentation root
/// reaches is covered by the `lane` of the Surfaces the seat key's class
/// names. The admitted operator is not judged.
pub fn require_root_target_covered(
    state: &AppState,
    ctx: &HandlerContext,
    principal_id: &str,
    root_ref: &str,
    lane: CeilingLane,
    target_ref: &str,
) -> Result<()> {
    let Some((class_id, surfaces)) = class_ceiling(state, ctx, principal_id, root_ref)? else {
        return Ok(());
    };
    let Some(service) = target_ref.strip_prefix(SERVICE_REF_PREFIX) else {
        return Err(uncovered_refusal(root_ref, &class_id, lane, target_ref));
    };
    let capability = format!("{SERVICE_PREFIX}{service}");
    let union = match lane {
        CeilingLane::Sources => &surfaces.sources,
        CeilingLane::Affordances => &surfaces.affordances,
    };
    if union
        .iter()
        .any(|parent| grant_matches(parent, &capability))
    {
        return Ok(());
    }
    Err(uncovered_refusal(root_ref, &class_id, lane, &capability))
}

fn uncovered_refusal(
    root_ref: &str,
    class_id: &str,
    lane: CeilingLane,
    uncovered: &str,
) -> anyhow::Error {
    let service = uncovered.strip_prefix(SERVICE_PREFIX).unwrap_or(uncovered);
    let lane = match lane {
        CeilingLane::Sources => "sources",
        CeilingLane::Affordances => "affordances",
    };
    refused(format!(
        "`{root_ref}` cannot be opened for this seat: it reaches `{service}` ({lane}), which no Surface of membership class `{class_id}` reaches; the class's surfaces in the membership section bound what a presentation may reach"
    ))
}

/// The class and the union of its Surfaces' ceilings, or `None` for the
/// operator.
fn class_ceiling(
    state: &AppState,
    ctx: &HandlerContext,
    principal_id: &str,
    root_ref: &str,
) -> Result<Option<(String, SurfaceCapabilitySpec)>> {
    let Some((class_id, surfaces)) =
        admitted_class_surfaces(state, principal_id, root_ref, lillux::time::unix_secs_now())?
    else {
        return Ok(None);
    };
    let union = surfaces_ceiling(state, ctx, &surfaces)?;
    Ok(Some((class_id, union)))
}

fn surfaces_ceiling(
    state: &AppState,
    ctx: &HandlerContext,
    surface_refs: &[String],
) -> Result<SurfaceCapabilitySpec> {
    use ryeos_engine::canonical_ref::CanonicalRef;
    use ryeos_engine::contracts::SubjectResolutionAuthority;
    use ryeos_engine::engine::EffectiveItemRequest;

    let prepared = crate::handlers::ui_invocations_dispatch::prepare_item_ref(
        ctx,
        state,
        &state.config.app_root,
        None,
    )?;
    prepared
        .exec_ctx
        .engine
        .with_checked_bundle_generation(|generation| -> Result<_> {
            let mut union = SurfaceCapabilitySpec::default();
            for surface_ref in surface_refs {
                let item_ref = CanonicalRef::parse(surface_ref).map_err(|error| {
                    refused(format!(
                        "the membership class names `{surface_ref}`, which is not a canonical ref: {error}"
                    ))
                })?;
                let surface = generation.effective_item(EffectiveItemRequest {
                    logical_project: prepared.exec_ctx.plan_ctx.signer_project().clone(),
                    expected_kind: Some(item_ref.kind.clone()),
                    item_ref,
                    project_root: None,
                    subject_resolution_authority:
                        SubjectResolutionAuthority::for_live_project_root(None),
                })?;
                let Some(capabilities) = surface.composed_value.get("capabilities") else {
                    continue;
                };
                let spec: SurfaceCapabilitySpec = serde_json::from_value(capabilities.clone())?;
                union.sources.extend(spec.sources);
                union.affordances.extend(spec.affordances);
            }
            Ok(union)
        })
}
