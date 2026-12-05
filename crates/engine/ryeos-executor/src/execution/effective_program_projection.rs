//! Read-only projection of the exact effective program a fresh managed launch
//! would admit under current authority.
//!
//! This module owns the common hook-capture/finalization path used by both
//! managed launch and UI projection. Projection never mints a token, capsule,
//! thread, or runtime and refuses kinds with launch-only augmentation.

use std::path::{Path, PathBuf};

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{PlanContext, SubjectResolutionAuthority};
use ryeos_engine::effective_program::FinalizedEffectiveProgram;
use ryeos_engine::hooks::EffectiveHookPlan;
#[cfg(test)]
use ryeos_engine::hooks::HookLayer;
use ryeos_engine::launch_config::{LaunchConfigProofStatus, LaunchConfigSnapshotSet};
use ryeos_engine::project_content::AuthoritativeProjectContent;
use ryeos_engine::resolution::{EffectiveDefinitionDigest, ResolutionOutput};

use crate::dispatch_error::DispatchError;

#[derive(Debug, Clone)]
pub struct EffectiveProgramProjection {
    pub canonical_ref: String,
    pub kind: String,
    pub root_source_content_digest: String,
    pub root_raw_content_digest: String,
    pub effective_definition_digest: EffectiveDefinitionDigest,
    pub resolution: ResolutionOutput,
}

/// Bounded projection storage supplied by a read-side caller. Implementations
/// are caches only: a hit is considered only after current resolution and
/// mutable configuration authority have been re-established.
pub trait EffectiveProgramProjectionCache {
    fn get(&self, key: &str) -> Option<EffectiveProgramProjection>;
    fn insert(&self, key: String, projection: EffectiveProgramProjection);
}

/// Request-scoped projection context. Expensive immutable request authority
/// and hook-source snapshots are captured once and reused across every graph
/// in one project-field read.
pub struct EffectiveProgramProjectionSession<'a> {
    engine: &'a ryeos_engine::engine::Engine,
    plan_context: PlanContext,
    project_root: Option<PathBuf>,
    /// Exact live project-content authority. When present, every project
    /// read of this session goes through it and `project_root` is only the
    /// resolution coordinate it answers for.
    project_content: Option<&'a dyn AuthoritativeProjectContent>,
    roots: ryeos_engine::item_resolution::ResolutionRoots,
    request_snapshot: ryeos_engine::engine::EffectiveRequestSnapshot,
    hook_snapshots: LaunchConfigSnapshotSet,
    /// Judged once from `plan_context.requested_by`, as the launch it previews
    /// judges it: a preview of project runtime authority for a key that is not
    /// the operator is refused with the launch's own code.
    project_mint: ryeos_app::runtime_capability_admission::ProjectMint,
}

impl<'a> EffectiveProgramProjectionSession<'a> {
    /// Project by walking `project_root` as an ordinary pathname. A caller
    /// holding a retained project directory uses
    /// [`Self::new_under_project_authority`] instead.
    pub fn new(
        engine: &'a ryeos_engine::engine::Engine,
        app_root: &Path,
        plan_context: &PlanContext,
        project_root: Option<&Path>,
    ) -> Result<Self, DispatchError> {
        Self::build(engine, app_root, plan_context, project_root, None)
    }

    /// Project a live project through its exact project-content authority.
    /// `project_root` is the resolution coordinate `project_content` answers
    /// for and is never reopened as a pathname.
    pub fn new_under_project_authority(
        engine: &'a ryeos_engine::engine::Engine,
        app_root: &Path,
        plan_context: &PlanContext,
        project_root: &Path,
        project_content: &'a dyn AuthoritativeProjectContent,
    ) -> Result<Self, DispatchError> {
        Self::build(
            engine,
            app_root,
            plan_context,
            Some(project_root),
            Some(project_content),
        )
    }

    fn build(
        engine: &'a ryeos_engine::engine::Engine,
        app_root: &Path,
        plan_context: &PlanContext,
        project_root: Option<&Path>,
        project_content: Option<&'a dyn AuthoritativeProjectContent>,
    ) -> Result<Self, DispatchError> {
        validate_projection_authority(plan_context, project_root)?;
        let roots = engine.resolution_roots(
            project_root.map(PathBuf::from),
            plan_context.signer_project().clone(),
        );
        let request_snapshot = match (project_root, project_content) {
            (Some(root), Some(content)) => engine
                .effective_request_snapshot_under_project_authority(
                    root,
                    content,
                    &plan_context.subject_resolution_authority,
                ),
            (_, None) => engine.effective_request_snapshot(
                project_root,
                &plan_context.subject_resolution_authority,
            ),
            (None, Some(_)) => {
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "projection project-content authority has no project root"
                )));
            }
        }
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
        let project = project_root.zip(project_content);
        let hook_snapshots = load_current_hook_snapshots(
            engine,
            &roots,
            &request_snapshot.parser_dispatcher,
            &request_snapshot.trust_store,
            project,
        )?;
        Ok(Self {
            engine,
            plan_context: plan_context.clone(),
            project_root: project_root.map(PathBuf::from),
            project_content,
            roots,
            request_snapshot,
            hook_snapshots,
            project_mint: projection_project_mint(engine, app_root, plan_context),
        })
    }

    /// The live project-content authority with the root it answers for.
    fn project(&self) -> Option<(&Path, &dyn AuthoritativeProjectContent)> {
        self.project_root.as_deref().zip(self.project_content)
    }

    pub fn prepare(
        &mut self,
        canonical_ref: &CanonicalRef,
        cache: Option<&dyn EffectiveProgramProjectionCache>,
    ) -> Result<EffectiveProgramProjection, DispatchError> {
        let mut mutable_authority_races = 0usize;
        loop {
            self.refresh_hook_snapshots_if_needed()?;
            let prepared = self.resolve_projection_input(canonical_ref)?;
            let cache_key =
                projection_cache_key(&prepared, &self.request_snapshot, &self.hook_snapshots)?;
            if let Some(projection) = cache.and_then(|cache| cache.get(&cache_key)) {
                return Ok(projection);
            }

            match capture_and_finalize_with_project_authority(
                self.engine,
                &prepared.kind,
                prepared.resolution,
                &prepared.effective_caps,
                &self.roots,
                &self.request_snapshot.trust_store,
                self.project(),
                &self.hook_snapshots,
                None,
            ) {
                Err(DispatchError::LaunchPreparationFailed { code, .. })
                    if code == "effective_program_authority_changed"
                        && mutable_authority_races
                            < ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES =>
                {
                    mutable_authority_races = mutable_authority_races.saturating_add(1);
                    self.hook_snapshots = load_current_hook_snapshots(
                        self.engine,
                        &self.roots,
                        &self.request_snapshot.parser_dispatcher,
                        &self.request_snapshot.trust_store,
                        self.project(),
                    )?;
                    tracing::warn!(
                        attempt = mutable_authority_races,
                        max_retries = ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES,
                        canonical_ref = %canonical_ref,
                        "retrying projected effective-program capture after concurrent authority edit"
                    );
                }
                Ok(effective_program) => {
                    let effective_definition_digest =
                        effective_program.effective_definition_digest().clone();
                    let (resolution, _) = effective_program.into_parts();
                    let projection = EffectiveProgramProjection {
                        canonical_ref: canonical_ref.to_string(),
                        kind: prepared.kind,
                        root_source_content_digest: prepared.root_source_content_digest,
                        root_raw_content_digest: prepared.root_raw_content_digest,
                        effective_definition_digest,
                        resolution,
                    };
                    if let Some(cache) = cache {
                        cache.insert(cache_key, projection.clone());
                    }
                    return Ok(projection);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn refresh_hook_snapshots_if_needed(&mut self) -> Result<(), DispatchError> {
        match self
            .hook_snapshots
            .dependency_proof
            .revalidate_under_authority_status(
                &self
                    .engine
                    .launch_config_roots(&self.roots)
                    .map_err(DispatchError::from_config_roots)?,
                self.project(),
            ) {
            LaunchConfigProofStatus::Current => Ok(()),
            LaunchConfigProofStatus::MutableAuthorityChanged => {
                self.hook_snapshots = load_current_hook_snapshots(
                    self.engine,
                    &self.roots,
                    &self.request_snapshot.parser_dispatcher,
                    &self.request_snapshot.trust_store,
                    self.project(),
                )?;
                Ok(())
            }
            LaunchConfigProofStatus::ImmutableAuthorityMismatch => Err(DispatchError::Internal(
                anyhow::anyhow!("projection hook-source proof mismatched immutable authority"),
            )),
        }
    }

    fn resolve_projection_input(
        &self,
        canonical_ref: &CanonicalRef,
    ) -> Result<PreparedProjectionInput, DispatchError> {
        let (resolved, closure) = match self.project() {
            Some((project_root, project_content)) => {
                let attestation = self
                    .engine
                    .resolve_attested_under_project_authority(
                        &self.plan_context,
                        canonical_ref,
                        project_root,
                        project_content,
                    )
                    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
                let resolved = attestation.verified_subject().resolved.clone();
                let closure = self
                    .engine
                    .resolve_verified_resolution_closure_under_project_authority(
                        &self.plan_context,
                        &attestation,
                        project_root,
                        project_content,
                    )
                    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
                (resolved, closure)
            }
            None => {
                let resolved = self
                    .engine
                    .resolve(&self.plan_context, canonical_ref)
                    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
                let attestation = self
                    .engine
                    .verify_attested(&self.plan_context, resolved.clone())
                    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
                let closure = self
                    .engine
                    .resolve_verified_resolution_closure(
                        &self.plan_context,
                        &attestation,
                        self.project_root.clone(),
                    )
                    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
                (resolved, closure)
            }
        };
        let root_source_content_digest = resolved.content_hash.clone();
        let root_raw_content_digest = resolved.raw_content_digest.clone();
        let kind = resolved.kind.clone();
        let (resolution, _, _) = closure.into_parts();

        // A projection launches nothing, so it refuses only unsigned work; the
        // refusal stays the typed launch-policy error, never an internal one.
        super::launch::refuse_unsigned_effective_trust(
            resolution.effective_trust_class,
            &canonical_ref.to_string(),
            &kind,
        )?;
        let execution = self
            .engine
            .kinds
            .get(&kind)
            .and_then(|schema| schema.execution())
            .ok_or_else(|| {
                DispatchError::Internal(anyhow::anyhow!(
                    "effective-program projection kind `{kind}` is not executable"
                ))
            })?;
        if !execution.launch_augmentations.is_empty() {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "effective-program projection refuses kind `{kind}` because it declares launch-only augmentation"
            )));
        }
        validate_external_content_contract(self.engine, &kind, &resolution)?;
        if resolution
            .composed
            .composed
            .get("external_content")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|declarations| !declarations.is_empty())
        {
            return Err(DispatchError::LaunchPreparationFailed {
                code: "environment_unproven".to_string(),
                message: format!(
                    "effective-program projection refuses `{canonical_ref}` because its external content is realized only during launch admission"
                ),
                classification: "unavailable".to_string(),
                binding: None,
                details: Box::default(),
            });
        }

        let declared_caps = super::launch::derive_effective_caps(&resolution.composed);
        ryeos_bundle::runtime_authority::reject_disallowed_composed_grants(&declared_caps)
            .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
        let runtime_caps = crate::dispatch::mint_runtime_capability_caps(
            resolution.composed.composed.get("requires"),
            &resolved,
            resolution.effective_trust_class,
            self.engine,
            self.project_mint,
        )
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
        let effective_caps = declared_caps
            .into_iter()
            .chain(runtime_caps)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        Ok(PreparedProjectionInput {
            kind,
            root_source_content_digest,
            root_raw_content_digest,
            resolution,
            effective_caps,
        })
    }
}

struct PreparedProjectionInput {
    kind: String,
    root_source_content_digest: String,
    root_raw_content_digest: String,
    resolution: ResolutionOutput,
    effective_caps: Vec<String>,
}

/// Resolve, compose, capture, validate, and finalize one current graph through
/// the same authority path used by fresh managed launch. The returned value is
/// evidence only and cannot be converted into launch authority.
pub fn prepare_effective_program_projection(
    engine: &ryeos_engine::engine::Engine,
    app_root: &Path,
    plan_context: &PlanContext,
    project_root: Option<&Path>,
    canonical_ref: &CanonicalRef,
) -> Result<EffectiveProgramProjection, DispatchError> {
    let mut session =
        EffectiveProgramProjectionSession::new(engine, app_root, plan_context, project_root)?;
    session.prepare(canonical_ref, None)
}

/// The project-mint judgement a projection previews with: the same judgement
/// as the launch it previews, on the key the plan was requested by, never a
/// default.
pub(crate) fn projection_project_mint(
    engine: &ryeos_engine::engine::Engine,
    app_root: &Path,
    plan_context: &PlanContext,
) -> ryeos_app::runtime_capability_admission::ProjectMint {
    ryeos_app::runtime_capability_admission::ProjectMint::for_requested_by(
        app_root,
        &engine.trust_store,
        &plan_context.requested_by,
    )
}

fn validate_projection_authority(
    plan_context: &PlanContext,
    project_root: Option<&Path>,
) -> Result<(), DispatchError> {
    plan_context
        .subject_resolution_authority
        .validate_for_materialized_root(project_root)
        .map_err(|error| DispatchError::Internal(error.context("validate projection authority")))?;
    if !matches!(
        plan_context.subject_resolution_authority,
        SubjectResolutionAuthority::LiveFs | SubjectResolutionAuthority::Projectless
    ) {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "current effective-program projection requires live or projectless authority"
        )));
    }

    Ok(())
}

fn load_current_hook_snapshots(
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    parsers: &ryeos_engine::parsers::ParserDispatcher,
    trust_store: &ryeos_engine::trust::TrustStore,
    project: Option<(&Path, &dyn AuthoritativeProjectContent)>,
) -> Result<LaunchConfigSnapshotSet, DispatchError> {
    let config_roots = engine
        .launch_config_roots(roots)
        .map_err(DispatchError::from_config_roots)?;
    let declarations = ryeos_engine::hooks::hook_source_declarations();
    match project {
        Some((project_root, project_content)) => {
            super::launch_preparation::load_launch_config_set_under_project_content(
                &declarations,
                &config_roots,
                parsers,
                engine,
                trust_store,
                project_root,
                project_content,
            )
        }
        None => super::launch_preparation::load_launch_config_set_under_current_authority(
            &declarations,
            &config_roots,
            parsers,
            engine,
            trust_store,
            None,
        ),
    }
}

fn projection_cache_key(
    prepared: &PreparedProjectionInput,
    request_snapshot: &ryeos_engine::engine::EffectiveRequestSnapshot,
    hook_snapshots: &LaunchConfigSnapshotSet,
) -> Result<String, DispatchError> {
    #[derive(serde::Serialize)]
    struct Seed<'a> {
        schema: &'static str,
        engine_generation: &'a str,
        registry_fingerprint: &'a str,
        effective_trust_identity: &'a str,
        kind: &'a str,
        resolution: &'a ResolutionOutput,
        effective_caps: &'a [String],
        hook_snapshots: &'a std::collections::BTreeMap<
            String,
            ryeos_handler_protocol::LaunchConfigSnapshotWire,
        >,
        hook_dependency_proof_digest: String,
    }
    let value = serde_json::to_value(Seed {
        schema: "ryeos.effective_program_projection_cache.v1",
        engine_generation: &request_snapshot.request_engine_generation_identity,
        registry_fingerprint: &request_snapshot.registry_fingerprint,
        effective_trust_identity: &request_snapshot.effective_trust_identity,
        kind: &prepared.kind,
        resolution: &prepared.resolution,
        effective_caps: &prepared.effective_caps,
        hook_snapshots: &hook_snapshots.snapshots,
        hook_dependency_proof_digest: hook_snapshots
            .dependency_proof
            .identity_digest()
            .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?,
    })
    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
    let canonical = lillux::cas::canonical_json(&value)
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
    Ok(lillux::cas::sha256_hex(canonical.as_bytes()))
}

pub(crate) fn capture_and_finalize_fresh_effective_program(
    state: &ryeos_app::state::AppState,
    current_site_id: &str,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: ResolutionOutput,
    effective_caps: &[String],
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    parsers: &ryeos_engine::parsers::ParserDispatcher,
    trust_store: &ryeos_engine::trust::TrustStore,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
    inherited_external: Option<&ryeos_engine::external_realization::RealizedExternalContentSet>,
    selection_owner: Option<&str>,
    selection_context: Option<&ryeos_app::handler_context::HandlerContext>,
    product_selections: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
) -> Result<
    (
        FinalizedEffectiveProgram,
        Option<super::PendingCasPublication>,
    ),
    DispatchError,
> {
    let mut mutable_authority_races = 0usize;
    loop {
        match capture_and_finalize_fresh_effective_program_once(
            engine,
            state,
            current_site_id,
            kind,
            resolution.clone(),
            effective_caps,
            roots,
            parsers,
            trust_store,
            materialization,
            inherited_external,
            selection_owner,
            selection_context,
            product_selections,
        ) {
            Err(DispatchError::LaunchPreparationFailed { code, .. })
                if code == "effective_program_authority_changed"
                    && mutable_authority_races
                        < ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES =>
            {
                mutable_authority_races = mutable_authority_races.saturating_add(1);
                tracing::warn!(
                    attempt = mutable_authority_races,
                    max_retries = ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES,
                    kind,
                    "retrying effective-program capture after concurrent authority edit"
                );
            }
            result => return result,
        }
    }
}

fn capture_and_finalize_fresh_effective_program_once(
    engine: &ryeos_engine::engine::Engine,
    state: &ryeos_app::state::AppState,
    current_site_id: &str,
    kind: &str,
    resolution: ResolutionOutput,
    effective_caps: &[String],
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    parsers: &ryeos_engine::parsers::ParserDispatcher,
    trust_store: &ryeos_engine::trust::TrustStore,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
    inherited_external: Option<&ryeos_engine::external_realization::RealizedExternalContentSet>,
    selection_owner: Option<&str>,
    selection_context: Option<&ryeos_app::handler_context::HandlerContext>,
    product_selections: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
) -> Result<
    (
        FinalizedEffectiveProgram,
        Option<super::PendingCasPublication>,
    ),
    DispatchError,
> {
    validate_external_content_contract(engine, kind, &resolution)?;
    let config_roots = engine
        .launch_config_roots(roots)
        .map_err(DispatchError::from_config_roots)?;
    let snapshots = super::launch_preparation::load_launch_config_set_under_current_authority(
        &ryeos_engine::hooks::hook_source_declarations(),
        &config_roots,
        parsers,
        engine,
        trust_store,
        materialization,
    )?;
    let (resolution, validation) = capture_and_validate_with_hook_snapshots(
        engine,
        kind,
        resolution,
        effective_caps,
        trust_store,
        &snapshots,
    )?;
    let mut resolution =
        ryeos_engine::effective_program::capture_validated_effective_program_derived(
            resolution, validation,
        )
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
    let projectless_authority = ryeos_engine::contracts::SubjectResolutionAuthority::Projectless;
    let subject_resolution_authority = materialization
        .map(|binding| binding.subject_authority())
        .unwrap_or(&projectless_authority);
    let qualification_project_context_resolver =
        super::project_source::qualification_project_context_resolver(state);
    ryeos_app::operator_external_content::product_composition::admit_root_product_selections(
        state,
        current_site_id,
        engine,
        roots,
        subject_resolution_authority,
        &mut resolution,
        selection_owner,
        selection_context,
        product_selections,
        Some(qualification_project_context_resolver.as_ref()),
        false,
    )
    .map_err(admission_error)?;
    let captured_external = ryeos_app::external_content_admission::admit_external_realizations(
        state,
        engine,
        kind,
        &mut resolution,
        roots,
        subject_resolution_authority,
        inherited_external,
    )
    .map_err(admission_error)?;
    let finalized = capture_and_finalize_with_hook_snapshots(
        engine,
        kind,
        resolution,
        effective_caps,
        roots,
        trust_store,
        materialization,
        &snapshots,
        captured_external.as_ref(),
    )?;
    Ok((
        finalized,
        captured_external.and_then(|captured| captured.into_publication()),
    ))
}

/// Validate one already-admitted managed program without turning it into
/// execution authority.
///
/// Static validation captures the same authored/configured hook plan and
/// invokes the same kind-declared effective validator as launch. It does not
/// realize external content, finalize an effective definition, build an
/// execution plan, materialize an executor, or mint durable lifecycle state.
pub(crate) fn validate_admitted_effective_program(
    state: &ryeos_app::state::AppState,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: ResolutionOutput,
    effective_caps: &[String],
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    parsers: &ryeos_engine::parsers::ParserDispatcher,
    trust_store: &ryeos_engine::trust::TrustStore,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
) -> Result<
    Option<ryeos_app::external_content_admission::ExternalContentValidationPreview>,
    DispatchError,
> {
    validate_external_content_contract(engine, kind, &resolution)?;

    let config_roots = engine
        .launch_config_roots(roots)
        .map_err(DispatchError::from_config_roots)?;
    let project = materialization
        .map(|binding| binding.authoritative_project_content())
        .transpose()
        .map_err(DispatchError::Internal)?
        .flatten()
        .map(|(root, content)| {
            (
                root,
                content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
            )
        });
    let projectless_authority = ryeos_engine::contracts::SubjectResolutionAuthority::Projectless;
    let subject_resolution_authority = materialization
        .map(|binding| binding.subject_authority())
        .unwrap_or(&projectless_authority);
    let mut mutable_authority_races = 0usize;
    loop {
        let snapshots = super::launch_preparation::load_launch_config_set_under_current_authority(
            &ryeos_engine::hooks::hook_source_declarations(),
            &config_roots,
            parsers,
            engine,
            trust_store,
            materialization,
        )?;
        capture_and_validate_with_hook_snapshots(
            engine,
            kind,
            resolution.clone(),
            effective_caps,
            trust_store,
            &snapshots,
        )?;
        match snapshots
            .dependency_proof
            .revalidate_under_authority_status(&config_roots, project)
        {
            LaunchConfigProofStatus::Current => {
                return ryeos_app::external_content_admission::preview_external_content_pins(
                    state,
                    engine,
                    kind,
                    &resolution,
                    roots,
                    subject_resolution_authority,
                )
                .map_err(DispatchError::Internal);
            }
            LaunchConfigProofStatus::MutableAuthorityChanged
                if mutable_authority_races
                    < ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES =>
            {
                mutable_authority_races = mutable_authority_races.saturating_add(1);
                tracing::warn!(
                    attempt = mutable_authority_races,
                    max_retries = ryeos_app::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES,
                    kind,
                    "retrying static effective-program validation after concurrent authority edit"
                );
            }
            LaunchConfigProofStatus::MutableAuthorityChanged => {
                return Err(DispatchError::LaunchPreparationFailed {
                    code: "effective_program_authority_changed".to_string(),
                    message: "effective-program validation authority changed concurrently"
                        .to_string(),
                    classification: "unavailable".to_string(),
                    binding: None,
                    details: Box::default(),
                });
            }
            LaunchConfigProofStatus::ImmutableAuthorityMismatch => {
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "immutable effective-program validation authority mismatched"
                )));
            }
        }
    }
}

/// Validate the kind-owned external-content declaration before either static
/// preview or launch capture. The declaration is authored input, so a strict
/// contract rejection is a caller error; failure to derive its declaring
/// authority remains an internal resolution invariant.
fn validate_external_content_contract(
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: &ResolutionOutput,
) -> Result<(), DispatchError> {
    let external_contract = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.external_content_contract());
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
    ryeos_engine::external_content::authored_external_content_shape(
        &resolution.composed.composed,
        external_contract,
        declarer,
    )
    .map_err(invalid_external_content)?;
    Ok(())
}

fn invalid_external_content(error: anyhow::Error) -> DispatchError {
    DispatchError::LaunchPreparationFailed {
        code: "invalid_external_content".to_string(),
        message: error.to_string(),
        classification: "caller".to_string(),
        binding: None,
        details: Box::default(),
    }
}

fn capture_and_finalize_with_hook_snapshots(
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: ResolutionOutput,
    effective_caps: &[String],
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    trust_store: &ryeos_engine::trust::TrustStore,
    materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
    snapshots: &LaunchConfigSnapshotSet,
    external_realization: Option<
        &ryeos_app::external_content_admission::AdmittedExternalRealizations,
    >,
) -> Result<FinalizedEffectiveProgram, DispatchError> {
    let project = materialization
        .map(|binding| binding.authoritative_project_content())
        .transpose()
        .map_err(DispatchError::Internal)?
        .flatten()
        .map(|(root, content)| (root, content as &dyn AuthoritativeProjectContent));
    capture_and_finalize_with_project_authority(
        engine,
        kind,
        resolution,
        effective_caps,
        roots,
        trust_store,
        project,
        snapshots,
        external_realization,
    )
}

/// Capture, validate and finalize under `project`, the authority whose
/// project-space launch-config dependencies the finalization proof checks.
/// `None` checks them by pathname.
fn capture_and_finalize_with_project_authority(
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    mut resolution: ResolutionOutput,
    effective_caps: &[String],
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    trust_store: &ryeos_engine::trust::TrustStore,
    project: Option<(&Path, &dyn AuthoritativeProjectContent)>,
    snapshots: &LaunchConfigSnapshotSet,
    external_realization: Option<
        &ryeos_app::external_content_admission::AdmittedExternalRealizations,
    >,
) -> Result<FinalizedEffectiveProgram, DispatchError> {
    let was_prepared = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.hooks.as_ref())
        .is_some_and(|hooks| {
            resolution
                .composed
                .derived
                .contains_key(&hooks.plan_derived)
        });
    let previous =
        ryeos_engine::effective_program::take_recovered_effective_program_derived(&mut resolution);
    let (resolution, validation) = capture_and_validate_with_hook_snapshots(
        engine,
        kind,
        resolution,
        effective_caps,
        trust_store,
        snapshots,
    )?;
    let candidate = if was_prepared {
        ryeos_engine::effective_program::relock_recovered_effective_program(
            resolution, validation, previous,
        )
    } else {
        ryeos_engine::effective_program::lock_validated_effective_program(resolution, validation)
    }
    .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
    let config_roots = engine
        .launch_config_roots(roots)
        .map_err(DispatchError::from_config_roots)?;
    let proof = ryeos_engine::effective_program::prove_finalization_authority(
        &candidate,
        engine
            .kinds
            .get(kind)
            .and_then(|schema| schema.external_content_contract()),
        std::slice::from_ref(&snapshots.dependency_proof),
        &config_roots,
        project,
        external_realization.map(|captured| captured.finalization_evidence()),
        None,
    )
    .map_err(|error| match error {
        ryeos_engine::error::EngineError::MutableEffectiveProgramAuthorityChanged => {
            DispatchError::LaunchPreparationFailed {
                code: "effective_program_authority_changed".to_string(),
                message: error.to_string(),
                classification: "unavailable".to_string(),
                binding: None,
                details: Box::default(),
            }
        }
        error => DispatchError::Internal(anyhow::anyhow!(error)),
    })?;
    ryeos_engine::effective_program::finalize_effective_program(candidate, proof)
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))
}

fn capture_and_validate_with_hook_snapshots(
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: ResolutionOutput,
    effective_caps: &[String],
    trust_store: &ryeos_engine::trust::TrustStore,
    snapshots: &LaunchConfigSnapshotSet,
) -> Result<
    (
        ResolutionOutput,
        ryeos_engine::effective_program::EffectiveValidationSuccess,
    ),
    DispatchError,
> {
    ryeos_app::effective_program_preparation::capture_and_validate_with_hook_snapshots(
        engine,
        kind,
        resolution,
        effective_caps,
        trust_store,
        snapshots,
    )
    .map_err(hook_plan_error)
}

pub(crate) fn validate_captured_hook_plan_pre_spawn(
    plan: &EffectiveHookPlan,
) -> Result<(), DispatchError> {
    ryeos_app::effective_program_preparation::validate_captured_hook_plan_pre_spawn(plan)
        .map_err(hook_plan_error)
}

/// A hook action the launch parser refuses is an authoring fault in the
/// launched content: a typed configuration refusal naming the layer and hook,
/// not an internal error. Every other failure stays internal.
fn hook_plan_error(error: anyhow::Error) -> DispatchError {
    use ryeos_app::effective_program_preparation::HookActionInvalid;
    use ryeos_handler_protocol::LaunchDiagnosticScalarWire;
    let Some(invalid) = error.downcast_ref::<HookActionInvalid>() else {
        return DispatchError::Internal(error);
    };
    DispatchError::LaunchPreparationFailed {
        code: HookActionInvalid::CODE.to_owned(),
        message: invalid.to_string(),
        classification: "configuration".to_owned(),
        binding: None,
        details: Box::new(std::collections::BTreeMap::from([
            (
                "layer".to_owned(),
                LaunchDiagnosticScalarWire::String(invalid.layer.clone()),
            ),
            (
                "hook_id".to_owned(),
                LaunchDiagnosticScalarWire::String(invalid.hook_id.clone()),
            ),
        ])),
    }
}

/// Content admission failures stay internal, except a large object scrub
/// quarantined: that is an operator-correctable refusal naming its cure.
fn admission_error(error: anyhow::Error) -> DispatchError {
    super::external_content::classify_quarantined_large_object(&error)
        .unwrap_or_else(|| DispatchError::Internal(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::contracts::ItemSpace;
    use ryeos_engine::hooks::{
        EFFECTIVE_HOOK_PLAN_SCHEMA, EffectiveHookLayer, ExpressionCondition, HOOK_CONTEXT_SCHEMA,
        HookContextContract, HookDefinition, HookEventContract, HookResultMode, HookSourceEvidence,
    };
    use ryeos_engine::resolution::TrustClass;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn hook_snapshots_over_a_project_at_the_node_config_directory_refuse_with_a_code() {
        let app = tempfile::tempdir().unwrap();
        let own = app.path().canonicalize().unwrap();
        std::fs::create_dir_all(own.join(".ryeos")).unwrap();
        let parsers = || {
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            )
        };
        let engine = ryeos_engine::engine::Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            parsers(),
            Vec::new(),
        )
        .with_node_config_root(own.clone());
        let roots = engine.resolution_roots(
            Some(own),
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
            ),
        );
        let refused = load_current_hook_snapshots(
            &engine,
            &roots,
            &parsers(),
            &ryeos_engine::trust::TrustStore::empty(),
            None,
        )
        .expect_err("a project at the node-config directory must refuse");
        assert_eq!(refused.code(), "config_root_ambiguous");
        assert_eq!(
            refused.http_status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[test]
    fn authored_external_content_rejection_is_a_non_retryable_caller_error() {
        let error = invalid_external_content(anyhow::anyhow!(
            "pinned external content digest is not canonical"
        ));
        assert_eq!(error.code(), "invalid_external_content");
        assert_eq!(error.http_status(), axum::http::StatusCode::BAD_REQUEST);
        assert!(!error.retryable());
        assert!(error.to_string().contains("digest is not canonical"));
    }

    fn plan(action: serde_json::Value, caps: Vec<&str>) -> EffectiveHookPlan {
        let hook = HookDefinition {
            id: "configured-audit".to_string(),
            event: "graph_completed".to_string(),
            result: HookResultMode::Observation,
            condition: ExpressionCondition::Absent,
            steer: None,
            action,
        };
        EffectiveHookPlan {
            schema: EFFECTIVE_HOOK_PLAN_SCHEMA.to_string(),
            owner_kind: "graph".to_string(),
            event_contracts: BTreeMap::from([(
                "graph_completed".to_string(),
                HookEventContract {
                    context_contract: HookContextContract {
                        schema: HOOK_CONTEXT_SCHEMA.to_string(),
                        allowed_roots: BTreeSet::from(["event".to_string()]),
                    },
                    allowed_results: BTreeSet::from([HookResultMode::Observation]),
                },
            )]),
            authored: EffectiveHookLayer::empty(),
            builtin: EffectiveHookLayer::empty(),
            infrastructure: EffectiveHookLayer::empty(),
            context: EffectiveHookLayer::empty(),
            operator: EffectiveHookLayer {
                hooks: vec![hook],
                dispatch_caps: caps.into_iter().map(str::to_string).collect(),
            },
            project: EffectiveHookLayer::empty(),
            sources: vec![HookSourceEvidence {
                layer: HookLayer::Operator,
                canonical_ref: "config:ryeos-runtime/hooks/operator".to_string(),
                source_space: ItemSpace::Node,
                trust_class: TrustClass::TrustedNode,
                signer_fingerprint: "f".repeat(64),
                source_raw_content_digest: "a".repeat(64),
            }],
        }
    }

    #[test]
    fn configured_action_must_be_covered_by_source_owned_grants() {
        let action = serde_json::json!({
            "item_id": "tool:test/audit",
            "ref_bindings": {},
            "params": {},
        });
        validate_captured_hook_plan_pre_spawn(&plan(
            action.clone(),
            vec!["ryeos.execute.tool.test/audit"],
        ))
        .unwrap();
        let error = validate_captured_hook_plan_pre_spawn(&plan(
            action,
            vec!["ryeos.execute.tool.test/other"],
        ))
        .unwrap_err();
        assert!(error.to_string().contains("source-owned dispatch grants"));
    }

    #[test]
    fn templated_target_requires_kind_wide_source_authority() {
        let action = serde_json::json!({
            "item_id": "tool:${event.target}",
            "ref_bindings": {},
            "params": {},
        });
        validate_captured_hook_plan_pre_spawn(&plan(action.clone(), vec!["ryeos.execute.tool.*"]))
            .unwrap();
        assert!(
            validate_captured_hook_plan_pre_spawn(&plan(
                action,
                vec!["ryeos.execute.tool.test/audit"],
            ))
            .is_err()
        );
    }

    #[test]
    fn plan_references_are_compiled_before_spawn() {
        let mut invalid = plan(
            serde_json::json!({
                "item_id": "tool:test/audit",
                "ref_bindings": {},
                "params": "${state.secret}",
            }),
            vec!["ryeos.execute.tool.test/audit"],
        );
        invalid.operator.hooks[0].result = HookResultMode::Observation;
        let error = validate_captured_hook_plan_pre_spawn(&invalid).unwrap_err();
        assert!(error.to_string().contains("undeclared root `state`"));
    }

    #[test]
    fn an_authored_hook_action_the_parser_refuses_is_a_typed_configuration_refusal() {
        let missing_bindings = plan(
            serde_json::json!({
                "item_id": "directive:test/summarize",
                "thread": "inline",
                "params": {},
            }),
            vec![],
        );
        let error = validate_captured_hook_plan_pre_spawn(&missing_bindings).unwrap_err();
        assert_eq!(error.code(), "hook_action_invalid");
        assert_eq!(
            error.http_status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );
        let message = error.to_string();
        assert!(
            message.contains("missing field `ref_bindings`"),
            "{message}"
        );
        let DispatchError::LaunchPreparationFailed { details, .. } = &error else {
            panic!("expected a launch-preparation refusal, got {error:?}");
        };
        assert!(details.contains_key("hook_id") && details.contains_key("layer"));
    }
}
