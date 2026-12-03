//! Non-spawning reconstruction of a current direct verifier's launch artifact.
//!
//! Product qualification is narrower than ordinary execution: the current
//! eligibility check requires exact executable provenance and therefore
//! refuses node-policy commands. This module does not publish an object, mint
//! a thread, or weaken ordinary direct execution's existing NodePolicy lane.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_engine::contracts::{EffectivePrincipal, ItemSpace, ProjectContext};
use ryeos_engine::resolution::TrustClass;
use ryeos_state::objects::{AdmittedLaunchArtifactIdentity, DirectExecutableIdentity};

use crate::handler_context::HandlerContext;
use crate::state::AppState;
use crate::thread_lifecycle::ResolvedExecutionRequest;

/// Reconstruct the exact current direct-launch artifact for an already
/// authenticated, projectless Bundle verifier and its already-proved D2.
///
/// The caller remains responsible for comparing the returned structured
/// identity with signed retained qualification testimony. `finalized_program`
/// must carry the same current source/selection/realization D2 whose authority
/// was checked against that testimony; this helper does not resolve products
/// or current qualification heads again. Root admission remains the verified
/// pre-augmentation D0/request authority.
///
/// Plan preparation resolves the executor chain and protocol through the
/// Engine and may start handler processes, so it runs with no CAS guard. Only
/// the final identity projection, which reads the exact realization-member
/// manifest from CAS and consults the static kind registry, runs in its own
/// short guarded segment.
pub(super) fn reconstruct_current_direct_artifact_identity(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    context: &HandlerContext,
    request_engine: &Arc<ryeos_engine::engine::Engine>,
    resolved: &ResolvedExecutionRequest,
    finalized_program: &ryeos_engine::effective_program::FinalizedEffectiveProgram,
    logical_project_root: Option<&std::path::Path>,
) -> anyhow::Result<(
    AdmittedLaunchArtifactIdentity,
    crate::thread_lifecycle::ComparablePlan,
)> {
    super::require_unguarded_resolution("current direct verifier artifact reconstruction")?;
    // The verifier runs on this node, but its owner can be an authenticated
    // remote operator. Use the same admitted-owner boundary as qualification
    // publication; transport locality must not replace principal/site proof.
    crate::operator_authority::require_admitted_operator(state, context)?;

    request_engine.with_checked_bundle_generation(|_| {
        let admission = resolved
            .root_admission
            .as_ref()
            .context("current qualification verifier has no root admission")?;
        if !Arc::ptr_eq(admission.request_engine(), request_engine) {
            bail!("current qualification verifier uses a different request engine");
        }
        admission.ensure_matches_request(resolved)?;
        admission.ensure_matches_plan_context(request_engine, &resolved.plan_context)?;

        let EffectivePrincipal::Local(principal) = &resolved.plan_context.requested_by else {
            bail!("independent product qualification rejects delegated verifier principals");
        };
        context.validate_execution_authority(
            &principal.fingerprint,
            &principal.scopes,
            &resolved.current_site_id,
            &resolved.origin_site_id,
        )?;
        if resolved.requested_by.as_deref() != Some(context.fingerprint.as_str()) {
            bail!("current qualification verifier owner differs from its handler authority");
        }
        match (
            &resolved.plan_context.project_context,
            admission.project_authority(),
        ) {
            (
                ProjectContext::None,
                ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. },
            ) => {}
            (
                ProjectContext::LocalPath { .. } | ProjectContext::SnapshotHash { .. },
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
                    ..
                },
            ) => {}
            _ => bail!("current direct qualification verifier has unsupported project authority"),
        }
        let verified_subject = admission.verified_subject();
        let finalized_resolution = finalized_program.resolution();
        if resolved.resolved_item.source_space != ItemSpace::Bundle
            || verified_subject.trust_class != ryeos_engine::contracts::TrustClass::Trusted
            || verified_subject.resolved.source_space != ItemSpace::Bundle
            || finalized_resolution.effective_trust_class != TrustClass::TrustedBundle
            || finalized_resolution.root.resolved_ref != resolved.item_ref
            || finalized_resolution.root.source_content_digest
                != resolved.resolved_item.content_hash
            || finalized_resolution.root.raw_content_digest
                != resolved.resolved_item.raw_content_digest
        {
            bail!("current qualification verifier is not the exact trusted Bundle executable");
        }
        if finalized_resolution
            .authored_definition_digest()
            .context("derive finalized current verifier authored identity")?
            != admission
                .resolution_output()
                .authored_definition_digest()
                .context("derive admitted current verifier authored identity")?
        {
            bail!("current qualification verifier artifact changed its admitted authored program");
        }

        let prepared = crate::thread_lifecycle::prepare_bundle_item_plan_for_qualification(
            request_engine,
            resolved,
            state.isolation.as_ref(),
            finalized_program,
            logical_project_root,
        )?;
        let protocol = crate::thread_lifecycle::resolve_direct_terminator_protocol(
            request_engine,
            resolved,
            state.isolation.as_ref(),
        )?;
        // Fresh consumption checks today's exact executable closure against
        // the original qualified execution. It does not launch that verifier
        // again or require this consumer to have its execution capabilities.
        // The consuming projection returns identity only; actual execution
        // keeps its enforced-isolation binding and descriptor admission.
        let (artifact, comparable_plan) = super::with_state_guard(authority, |guard| {
            prepared.into_current_artifact_identity_guarded(
                authority,
                guard,
                request_engine,
                finalized_resolution,
                &state.node_config.external_execution,
                state.isolation.verified_command_file_bytes(),
                logical_project_root,
                resolved,
                protocol,
            )
        })?;
        let AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            executable_identity,
            ..
        } = &artifact
        else {
            bail!("current Tool verifier produced a non-direct artifact identity");
        };
        if matches!(executable_identity, DirectExecutableIdentity::NodePolicy) {
            bail!(
                "independent product qualification requires exact verifier executable provenance"
            );
        }
        Ok((artifact, comparable_plan))
    })
}
