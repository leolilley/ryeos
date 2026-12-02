//! Admission of signed external-content declarations into retained state.
//!
//! This daemon-owned layer resolves admitted named roots and node policy. File
//! traversal and manifest construction remain meaning-blind state mechanics;
//! executors receive only the retained realization and never a live locator.

use std::path::Path;

use ryeos_engine::contracts::ItemSpace;
use ryeos_engine::external_content::{
    ExternalContentDeclaration, ExternalContentKind, ExternalContentRoot,
};
use ryeos_engine::external_realization::{
    ExternalRealizationProof, RealizationStore, RealizedExternalContent, RealizedExternalContentSet,
};
use ryeos_state::{
    DigestOnlyExternalContentSink, ExternalCapturePolicy, ExternalContentBlobSink,
    ExternalContentCaptureKind, LaunchCaptureBudget, MAX_CAPTURE_FILE_BYTES, PendingCasPublication,
};
use serde::Serialize;
use serde_json::Value;

use crate::state::AppState;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;

/// Exact, non-secret reason a retained content realization cannot be admitted.
///
/// Absence is an operator-correctable resource state, not an internal launch
/// failure.  Keeping it typed lets generic execution surfaces report a stable
/// code without matching an error string or learning anything about the
/// workload that requested the content.
#[derive(Debug, thiserror::Error)]
#[error("external-content consumer has no active operator binding")]
pub struct ExternalContentBindingUnavailable {
    pub manifest_hash: String,
    /// The consumer the missing binding names: its item ref, or the project
    /// identity of a project-product binding.
    pub consumer_ref: String,
    /// Present when the missing binding is a project-product binding.
    pub project: Option<ryeos_state::project_identity::ProjectIdentity>,
}

impl ExternalContentBindingUnavailable {
    /// The exact operator command that creates the missing binding, or that
    /// lists the consumer's bindings when it is not a project-product binding.
    pub fn fix(&self) -> String {
        match &self.project {
            Some(project) => format!(
                "stage the content, then run `ryeos --no-project external-content bind <staging-id> <request-digest> {} project_product --project-identity {project}` once to bind this product for every revision of the project",
                self.manifest_hash
            ),
            None => format!(
                "run `ryeos external-content bindings {} <installed_bundle|pinned_project> [project-snapshot-hash]` to list its bindings, and `ryeos external-content rebind` to renew a selected-product binding made at an earlier generation",
                self.consumer_ref
            ),
        }
    }
}

/// A consumer that would bind to its project identity has none: admission
/// established no owner and name for the project this launch runs in. No
/// binding is looked up; the snapshot is never used in its place.
#[derive(Debug, thiserror::Error)]
#[error(
    "external-content consumer {consumer_ref} has no established project identity ({reason}); a project-product binding cannot authorize it"
)]
pub struct ExternalContentProjectIdentityAbsent {
    pub consumer_ref: String,
    pub reason: ryeos_state::project_identity::LogicalProjectAbsence,
}

impl ExternalContentProjectIdentityAbsent {
    pub const CODE: &'static str = "external_content_project_identity_absent";

    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

/// A resolved consumer has declarations with no current operator binding.
///
/// A project-product binding covers every revision of its project, so its
/// fix is one bind per missing manifest. Selected-product bindings are
/// deliberately generation-scoped: a new project snapshot or a re-signed
/// consumer changes the consumer authority, so every earlier binding stops
/// authorizing it. Either way the operator must learn which declarations
/// failed and how to bind them, not read an untyped launch failure. The node
/// never creates or renews a binding on its own.
#[derive(Debug, Clone)]
pub struct ContentBindingMissing {
    /// The consumer's item ref, or the project identity of a
    /// project-product binding.
    pub consumer_ref: String,
    pub project_identity: Option<String>,
    pub project_snapshot_hash: Option<String>,
    pub effective_consumer_digest: Option<String>,
    /// Every declaration the preview observed, with its status. Only those
    /// not `ready` block admission.
    pub declarations: Vec<ExternalContentPinPreview>,
}

impl std::fmt::Display for ContentBindingMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for ContentBindingMissing {}

impl ContentBindingMissing {
    pub const CODE: &'static str = "content_binding_missing";

    pub fn from_preview(
        consumer: &ryeos_state::objects::ExternalContentConsumerAuthority,
        preview: &ExternalContentValidationPreview,
    ) -> Self {
        let (project_snapshot_hash, effective_consumer_digest) = match consumer {
            ryeos_state::objects::ExternalContentConsumerAuthority::InstalledBundle { .. }
            | ryeos_state::objects::ExternalContentConsumerAuthority::ProjectProduct { .. } => {
                (None, None)
            }
            ryeos_state::objects::ExternalContentConsumerAuthority::PinnedProject {
                project_snapshot_hash,
                effective_consumer_digest,
                ..
            } => (
                Some(project_snapshot_hash.clone()),
                Some(effective_consumer_digest.clone()),
            ),
        };
        Self {
            consumer_ref: consumer_label(consumer),
            project_identity: consumer.project().map(ToString::to_string),
            project_snapshot_hash,
            effective_consumer_digest,
            declarations: preview.declarations.clone(),
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The exact operator commands that inspect and create or renew the
    /// binding.
    pub fn fix(&self) -> String {
        if let Some(project) = &self.project_identity {
            let manifests = self
                .declarations
                .iter()
                .filter(|declaration| declaration.status != "ready")
                .filter_map(|declaration| {
                    declaration
                        .expected_digest
                        .as_deref()
                        .or(declaration.observed_digest.as_deref())
                })
                .collect::<Vec<_>>()
                .join(", ");
            return format!(
                "stage each missing manifest ({manifests}), then run `ryeos --no-project external-content bind <staging-id> <request-digest> <manifest> project_product --project-identity {project}` once for each"
            );
        }
        match &self.project_snapshot_hash {
            Some(snapshot) => format!(
                "run `ryeos external-content bindings {consumer} pinned_project {snapshot}` to see each declaration and its prior binding, then `ryeos external-content rebind <prior-binding-hash> {snapshot}` for each missing one",
                consumer = self.consumer_ref,
            ),
            None => format!(
                "run `ryeos external-content bindings {} installed_bundle` to see each declaration, then stage and `ryeos external-content bind` the missing manifest",
                self.consumer_ref
            ),
        }
    }

    fn message(&self) -> String {
        let missing = self
            .declarations
            .iter()
            .filter(|declaration| declaration.status != "ready")
            .map(|declaration| format!("{} ({})", declaration.id, declaration.status))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{} has no current content binding for: {missing}; {}",
            self.consumer_ref,
            self.fix()
        )
    }

    pub fn handler_error(&self) -> crate::handler_error::HandlerError {
        crate::handler_error::HandlerError::Structured {
            code: Self::CODE.to_owned(),
            status: 409,
            body: serde_json::json!({
                "code": Self::CODE,
                "error": self.message(),
                "consumer_ref": self.consumer_ref,
                "project_identity": self.project_identity,
                "project_snapshot_hash": self.project_snapshot_hash,
                "effective_consumer_digest": self.effective_consumer_digest,
                "declarations": self.declarations,
                "fix": self.fix(),
            }),
        }
    }
}

fn require_admission_binding(
    state: &AppState,
    cas: &lillux::CasStore,
    manifest_hash: &str,
    consumer: &ryeos_state::objects::ExternalContentConsumerAuthority,
) -> anyhow::Result<ryeos_state::objects::ExternalContentBinding> {
    crate::operator_external_content::require_active_binding(state, cas, manifest_hash, consumer)
        .map_err(|error| {
            if error
                .downcast_ref::<crate::operator_external_content::BindingNotActive>()
                .is_some()
            {
                return ExternalContentBindingUnavailable {
                    manifest_hash: manifest_hash.to_owned(),
                    consumer_ref: consumer_label(consumer),
                    project: consumer.project().cloned(),
                }
                .into();
            }
            error
        })
}

/// A pinned runtime slot as this launch's standing record states it. Built only
/// from the record in the launch's own derived values, which exists because the
/// profile verifier passed at this launch; nothing is cached and no binding is
/// written for it.
struct StandingSlot {
    runtime_ref: String,
    declaration: ExternalContentDeclaration,
    generation_digest: String,
}

/// What stands in for the operator's content binding when a pinned declaration
/// is sealed. Only the binding lookup differs between the two; every other
/// integrity check of the seal runs the same.
enum SealAuthority<'a> {
    /// An active operator binding for (manifest, consumer authority).
    OperatorBinding(&'a ryeos_state::objects::ExternalContentConsumerAuthority),
    /// The verified standing record of this launch, for exactly its
    /// (runtime ref, slot id, manifest hash) and no other declaration.
    StandingProfile(&'a StandingSlot),
}

fn require_seal_authority(
    state: &AppState,
    cas: &lillux::CasStore,
    declaration: &ExternalContentDeclaration,
    manifest_hash: &str,
    authority: &SealAuthority<'_>,
) -> anyhow::Result<()> {
    match authority {
        SealAuthority::OperatorBinding(consumer) => {
            require_admission_binding(state, cas, manifest_hash, consumer).map(|_| ())
        }
        SealAuthority::StandingProfile(slot) => {
            let expected = &slot.declaration;
            require_declaration_is_standing_slot(slot, declaration, manifest_hash)?;
            if slot.generation_digest != state.node_policy.generation_digest() {
                return Err(crate::operator_external_content::product_composition::standing_realization_refused(
                    crate::operator_external_content::product_composition::STANDING_REALIZATION_GENERATION_CHANGED,
                    format!(
                        "standing realization of slot `{}` of `{}` rests on a node policy generation that is no longer applied",
                        expected.id, slot.runtime_ref
                    ),
                ));
            }
            tracing::info!(
                runtime = %slot.runtime_ref,
                slot = %expected.id,
                generation = %slot.generation_digest,
                "sealing a pinned runtime slot on the applied node policy generation"
            );
            Ok(())
        }
    }
}

/// The standing record stands in for a binding only for the exact declaration
/// it built: same id, kind, mode, mount, manifest hash and no locator. Any
/// other declaration, even of the same manifest, is not covered.
fn require_declaration_is_standing_slot(
    slot: &StandingSlot,
    declaration: &ExternalContentDeclaration,
    manifest_hash: &str,
) -> anyhow::Result<()> {
    let expected = &slot.declaration;
    if declaration.id != expected.id
        || declaration.kind != expected.kind
        || declaration.mode != expected.mode
        || declaration.mount_root != expected.mount_root
        || declaration.mount != expected.mount
        || declaration.locator.is_some()
        || declaration.bundle_binary.is_some()
        || declaration.digest.as_deref() != expected.digest.as_deref()
        || expected.digest.as_deref() != Some(manifest_hash)
    {
        anyhow::bail!(
            "external content `{}` is not the standing realization of slot `{}` of `{}`",
            declaration.id,
            expected.id,
            slot.runtime_ref
        );
    }
    Ok(())
}

/// The pinned runtime slots of a launch's standing record. A host slot, an
/// absent record and a record with no pinned slot yield nothing: only a pinned
/// slot realizes content.
fn standing_slots(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<Vec<StandingSlot>> {
    let Some(record) = ryeos_engine::external_content::standing_runtime_realizations(resolution)?
    else {
        return Ok(Vec::new());
    };
    Ok(record
        .iter()
        .filter_map(|(runtime_ref, slot_id, realization)| {
            let declaration = ryeos_engine::external_content::standing_slot_declaration(
                slot_id,
                &realization.source,
            )?;
            let ryeos_engine::external_content::StandingRuntimeSource::Pinned {
                generation_digest,
                ..
            } = &realization.source
            else {
                return None;
            };
            Some(StandingSlot {
                runtime_ref: runtime_ref.to_owned(),
                declaration,
                generation_digest: generation_digest.clone(),
            })
        })
        .collect())
}

/// The consumer named in refusals: its item ref, or the project identity of a
/// project-product binding.
fn consumer_label(consumer: &ryeos_state::objects::ExternalContentConsumerAuthority) -> String {
    match (consumer.consumer_ref(), consumer.project()) {
        (Some(consumer_ref), _) => consumer_ref.to_owned(),
        (None, Some(project)) => project.to_string(),
        (None, None) => unreachable!("every consumer authority names an item or a project"),
    }
}

/// Called after the existing source-admission pass, by both binding and launch.
/// Declarative programs can have no executable source closure; do not invent
/// one or infer source-loading authority from the external-content declaration.
///
/// A project-dependent consumer without product selections binds to its
/// project identity. That identity is `logical_project`: the one admission
/// established for this resolution (its roots' signer project), the same one
/// item signature verification judged the signer against. It is never read
/// from the project tree, a path, a manifest or a seat. An absent identity is
/// a typed refusal; the snapshot is not used in its place.
pub(crate) fn consumer_authority(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
) -> anyhow::Result<ryeos_state::objects::ExternalContentConsumerAuthority> {
    if !consumer_binds_to_project_identity(resolution)? {
        return generation_scoped_consumer_authority(resolution, subject_resolution_authority);
    }
    match logical_project {
        ryeos_engine::contracts::LogicalProject::Stated(project) => Ok(
            ryeos_state::objects::ExternalContentConsumerAuthority::project_product(
                project.clone(),
            ),
        ),
        ryeos_engine::contracts::LogicalProject::Absent(reason) => {
            Err(ExternalContentProjectIdentityAbsent {
                consumer_ref: resolution.root.resolved_ref.clone(),
                reason: *reason,
            }
            .into())
        }
    }
}

/// Whether the consumer binds to its project identity: it depends on a
/// project (a project-space root, or a bundle root whose effective definition
/// depends on a project) and carries no product selections. The coherence
/// and signer checks are the same ones the generation-scoped derivation runs.
fn consumer_binds_to_project_identity(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<bool> {
    if resolution.root.signer_fingerprint.is_none() {
        anyhow::bail!(
            "locator-free external-content consumer has no verified publisher fingerprint"
        );
    }
    if resolution
        .composed
        .derived
        .contains_key(ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY)
    {
        return Ok(false);
    }
    match (resolution.root.source_space, &resolution.root.source_root) {
        (
            ryeos_engine::contracts::ItemSpace::Bundle,
            ryeos_engine::contracts::ItemSourceRoot::Bundle { .. },
        ) => Ok(bundle_consumer_depends_on_project(resolution)),
        (
            ryeos_engine::contracts::ItemSpace::Project,
            ryeos_engine::contracts::ItemSourceRoot::Project,
        ) => Ok(true),
        _ => anyhow::bail!(
            "external-content consumer has incoherent or unsupported source authority"
        ),
    }
}

/// The installed-bundle or generation-scoped authority of a consumer. A
/// project-dependent consumer gets the pinned-project authority at the exact
/// generation. Product selection uses this for consumers whose product
/// selections are, or are about to be, part of their identity; every other
/// caller goes through [`consumer_authority`].
pub(crate) fn generation_scoped_consumer_authority(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
) -> anyhow::Result<ryeos_state::objects::ExternalContentConsumerAuthority> {
    let publisher = resolution.root.signer_fingerprint.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "locator-free external-content consumer has no verified publisher fingerprint"
        )
    })?;
    match (resolution.root.source_space, &resolution.root.source_root) {
        (
            ryeos_engine::contracts::ItemSpace::Bundle,
            ryeos_engine::contracts::ItemSourceRoot::Bundle { .. },
        ) => {
            if bundle_consumer_depends_on_project(resolution) {
                let project_snapshot_hash = subject_resolution_authority
                    .operational_generation()
                    .ok_or_else(|| {
                    anyhow::anyhow!(
                        "project-composed bundle consumer requires exact generation authority"
                    )
                })?;
                pinned_project_consumer_authority(resolution, publisher, project_snapshot_hash)
            } else {
                ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
                    resolution.root.resolved_ref.clone(),
                    publisher,
                )
            }
        }
        (
            ryeos_engine::contracts::ItemSpace::Project,
            ryeos_engine::contracts::ItemSourceRoot::Project,
        ) => {
            let project_snapshot_hash = subject_resolution_authority
                .operational_generation()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "project external-content consumer requires exact generation authority"
                    )
                })?;
            pinned_project_consumer_authority(resolution, publisher, project_snapshot_hash)
        }
        _ => anyhow::bail!(
            "external-content consumer has incoherent or unsupported source authority"
        ),
    }
}

/// Expose the production consumer-authority derivation only to composed
/// admission fixtures. Tests still have to supply a real resolved definition
/// and exact subject authority; this seam does not mint either one.
#[cfg(feature = "test-support")]
pub fn derive_consumer_authority_for_test(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
) -> anyhow::Result<ryeos_state::objects::ExternalContentConsumerAuthority> {
    consumer_authority(resolution, subject_resolution_authority, logical_project)
}

/// Expose the generation-scoped derivation that product selection uses for a
/// product-slot consumer before its selections are inserted, only to
/// composed admission fixtures.
#[cfg(feature = "test-support")]
pub fn derive_generation_scoped_consumer_authority_for_test(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
) -> anyhow::Result<ryeos_state::objects::ExternalContentConsumerAuthority> {
    generation_scoped_consumer_authority(resolution, subject_resolution_authority)
}

/// The one predicate for project dependence of a resolution: its root, an
/// ancestor, or a referenced item is project-space. The consumer's own
/// resolution and every product relationship's resolution are judged by this
/// function, so no second place decides it.
pub fn resolution_has_project_contributor(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> bool {
    let project_source = |ancestor: &ryeos_engine::resolution::ResolvedAncestor| {
        ancestor.source_space == ryeos_engine::contracts::ItemSpace::Project
            || matches!(
                &ancestor.source_root,
                ryeos_engine::contracts::ItemSourceRoot::Project
            )
    };
    project_source(&resolution.root)
        || resolution.ancestors.iter().any(project_source)
        || resolution.referenced_items.iter().any(project_source)
}

/// Whether the admitted effective bundle definition depends on a project: a
/// project-scoped contributor, or a resolved product selection whose
/// relationship resolved from project space (recorded on the selection by the
/// predicate above). The outer execution subject alone is deliberately not
/// evidence of this: fixed bundle pins remain reusable under a pinned launch,
/// and a selection whose relationship is bundle-owned does not make the
/// consumer project-dependent. A source closure is owned by the resolution
/// root itself; its mere presence therefore cannot turn a bundle root into
/// project authority. A selections value that cannot be read counts as
/// dependent, so the consumer keeps generation scope.
pub(crate) fn bundle_consumer_depends_on_project(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> bool {
    resolution_has_project_contributor(resolution)
        || resolution
            .composed
            .derived
            .get(ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY)
            .is_some_and(|value| {
                serde_json::from_value::<
                    ryeos_state::external_content::products::composition::ResolvedExternalProductSelections,
                >(value.clone())
                .map_or(true, |selections| {
                    selections
                        .iter()
                        .any(|(_, selection)| selection.relationship_project_dependent)
                })
            })
}

fn pinned_project_consumer_authority(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    publisher: String,
    project_snapshot_hash: &str,
) -> anyhow::Result<ryeos_state::objects::ExternalContentConsumerAuthority> {
    let source_closure = resolution
        .composed
        .derived
        .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY)
        .map(ryeos_state::objects::EffectiveSourceClosureProjection::from_value)
        .transpose()?;
    let effective_consumer_digest =
        ryeos_engine::external_content::pre_external_realization_consumer_digest(resolution)?;
    ryeos_state::objects::ExternalContentConsumerAuthority::pinned_project(
        resolution.root.resolved_ref.clone(),
        publisher,
        project_snapshot_hash.to_owned(),
        effective_consumer_digest,
        source_closure,
    )
}

/// Admission evidence retained until the finalized launch capsule becomes the
/// authoritative durable root.
pub struct AdmittedExternalRealizations {
    proof: ExternalRealizationProof,
    store: ExternalRealizationStore,
    publication: Option<PendingCasPublication>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalContentPinPreview {
    pub id: String,
    pub expected_digest: Option<String>,
    pub observed_digest: Option<String>,
    pub binding_digest: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalContentValidationPreview {
    pub declarations: Vec<ExternalContentPinPreview>,
    pub ready_for_admission: bool,
}

/// Read-side result for a locator-free preparer-selected content dependency.
/// Realizations are present only when every exact retained manifest and
/// binding is currently ready; they are never serialized by public callers.
pub struct PortableContentDependencyPreview {
    pub validation: ExternalContentValidationPreview,
    pub realizations: Option<RealizedExternalContentSet>,
}

/// Observe the exact manifests a structurally valid declaration would pin.
/// This is validation-only: no object, blob, binding, or launch authority is
/// published. Strict admission continues to reject pending or mismatched pins.
pub fn preview_external_content_pins(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
) -> anyhow::Result<Option<ExternalContentValidationPreview>> {
    let contract = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.external_content_contract());
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)?;
    let Some(declarations) =
        ryeos_engine::external_content::effective_external_content_declarations(
            resolution, contract, declarer,
        )?
    else {
        return Ok(None);
    };

    Ok(Some(preview_external_content_declarations(
        state,
        engine,
        kind,
        resolution,
        roots,
        subject_resolution_authority,
        &declarations,
    )?))
}

/// Observe already checked declarations through the same bounded capture and
/// retained-binding readers as ordinary validation. Selection of literal-only
/// declarations grants no product selection or executable realization authority.
pub(crate) fn preview_external_content_declarations(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    declarations: &[ExternalContentDeclaration],
) -> anyhow::Result<ExternalContentValidationPreview> {
    let contract = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.external_content_contract());
    let mut budget = LaunchCaptureBudget::default();
    let mut sink = DigestOnlyExternalContentSink;
    let mut previews = Vec::with_capacity(declarations.len());
    let mut ready_for_admission = true;
    for declaration in declarations {
        let (observed_digest, binding_digest, status, ready) = if declaration
            .bundle_binary
            .is_some()
        {
            let (captured, manifest) =
                capture_declared_bundle_binary(engine, roots, resolution, declaration)?;
            budget.charge_entry()?;
            budget.charge_bytes(manifest.total_bytes)?;
            let observed = ryeos_state::external_content_manifest_digest(&manifest)?;
            // The source manifest and publisher are checked during capture;
            // the retained realization commits the exact captured bytes.
            drop(captured);
            (Some(observed), None, "captured", true)
        } else {
            match declaration.locator.as_ref() {
                Some(locator) => {
                    let base_path = resolve_named_root(engine, roots, &locator.root)?;
                    let base = lillux::PinnedDirectory::open(&base_path)?.ok_or_else(|| {
                        anyhow::anyhow!(
                            "external content root `{}` is unavailable",
                            locator.root.label()
                        )
                    })?;
                    let policy = ExternalCapturePolicy::new(
                        locator.path.clone(),
                        state.ignore_matcher.as_ref(),
                    )?;
                    let manifest = ryeos_state::capture_external_content_at(
                        &base,
                        &locator.path,
                        capture_kind(declaration.kind),
                        &declaration.exclude,
                        &policy,
                        &mut budget,
                        &mut sink,
                    )?;
                    let observed = ryeos_state::external_content_manifest_digest(&manifest)?;
                    let status = match declaration.mode {
                        ryeos_engine::external_content::ExternalContentMode::Captured => "captured",
                        ryeos_engine::external_content::ExternalContentMode::Pinned
                            if declaration.digest.as_deref() == Some(observed.as_str()) =>
                        {
                            "matched"
                        }
                        ryeos_engine::external_content::ExternalContentMode::Pinned => "mismatched",
                    };
                    let ready = status != "mismatched";
                    (Some(observed), None, status, ready)
                }
                None => preview_retained_external_content(
                    state,
                    contract,
                    resolution,
                    subject_resolution_authority,
                    roots.signer_project(),
                    declaration,
                )?,
            }
        };
        ready_for_admission &= ready;
        previews.push(ExternalContentPinPreview {
            id: declaration.id.clone(),
            expected_digest: declaration.digest.clone(),
            observed_digest,
            binding_digest,
            status: status.to_owned(),
        });
    }
    validate_retained_declaration_totals(state, contract, declarations)?;
    Ok(ExternalContentValidationPreview {
        declarations: previews,
        ready_for_admission,
    })
}

/// Preview one preparer-selected portable content dependency through the same
/// retained-manifest and exact-binding checks used by ordinary declarations.
/// Prepared content dependencies are deliberately locator-free, so this path
/// never opens an ambient named root and never stages a publication.
///
/// `logical_project` is the project identity admission established for the
/// outer launch (its resolution roots' signer project); a project-dependent
/// dependency binds to it, as it keeps the outer launch's generation.
pub fn preview_portable_content_dependency(
    state: &AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    policy: &ryeos_engine::runtime_registry::LaunchContentExternalPolicy,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
) -> anyhow::Result<ExternalContentValidationPreview> {
    Ok(preview_portable_content_dependency_with_realizations(
        state,
        resolution,
        policy,
        subject_resolution_authority,
        logical_project,
    )?
    .validation)
}

pub fn preview_portable_content_dependency_with_realizations(
    state: &AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    policy: &ryeos_engine::runtime_registry::LaunchContentExternalPolicy,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
) -> anyhow::Result<PortableContentDependencyPreview> {
    let contract = policy.declaration_contract();
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)?;
    let declarations = ryeos_engine::external_content::effective_external_content_declarations(
        resolution,
        Some(&contract),
        declarer,
    )?
    .ok_or_else(|| anyhow::anyhow!("content dependency has no external_content declaration"))?;
    if declarations.is_empty() {
        anyhow::bail!("content dependency has no external_content declaration");
    }
    let mut previews = Vec::with_capacity(declarations.len());
    let mut ready_for_admission = true;
    for declaration in &declarations {
        if declaration.locator.is_some() || declaration.bundle_binary.is_some() {
            anyhow::bail!(
                "portable content dependency `{}` contains a source selector",
                declaration.id
            );
        }
        let (observed_digest, binding_digest, status, ready) = preview_retained_external_content(
            state,
            Some(&contract),
            resolution,
            subject_resolution_authority,
            logical_project,
            declaration,
        )?;
        ready_for_admission &= ready;
        previews.push(ExternalContentPinPreview {
            id: declaration.id.clone(),
            expected_digest: declaration.digest.clone(),
            observed_digest,
            binding_digest,
            status: status.to_owned(),
        });
    }
    validate_retained_declaration_totals(state, Some(&contract), &declarations)?;
    let realizations = if ready_for_admission {
        Some(retained_realization_set(state, &declarations)?)
    } else {
        None
    };
    Ok(PortableContentDependencyPreview {
        validation: ExternalContentValidationPreview {
            declarations: previews,
            ready_for_admission,
        },
        realizations,
    })
}

/// Check storage-tier grants without changing the exact consumer binding.
/// Also used for the aggregate content supplied to a prepared execution target.
pub fn validate_retained_declaration_totals(
    state: &AppState,
    contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    declarations: &[ExternalContentDeclaration],
) -> anyhow::Result<()> {
    let authority = pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    validate_retained_declaration_totals_with_cas(&cas, contract, declarations)
}

fn validate_retained_declaration_totals_with_cas(
    cas: &lillux::CasStore,
    contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    declarations: &[ExternalContentDeclaration],
) -> anyhow::Result<()> {
    let mut ordinary_total = 0u64;
    let mut large_total = 0u64;
    for declaration in declarations {
        let Some(digest) = declaration
            .locator
            .is_none()
            .then_some(declaration.digest.as_deref())
            .flatten()
        else {
            continue;
        };
        let Some(value) = cas.get_object(digest)? else {
            continue;
        };
        match value.get("kind").and_then(Value::as_str) {
            Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
                let manifest =
                    ryeos_state::objects::ExternalContentManifestObject::from_value(&value)?;
                ordinary_total = ordinary_total
                    .checked_add(manifest.total_bytes)
                    .ok_or_else(|| {
                        anyhow::anyhow!("external-content realization byte total overflow")
                    })?;
                if ordinary_total > ryeos_state::objects::MAX_EXTERNAL_CONTENT_TOTAL_BYTES {
                    anyhow::bail!(
                        "retained content realizations exceed the content-tier launch bound"
                    );
                }
            }
            Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
                let manifest =
                    ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&value)?;
                large_total = large_total
                    .checked_add(manifest.total_bytes)
                    .ok_or_else(|| {
                        anyhow::anyhow!("large-content realization byte total overflow")
                    })?;
                let grant = contract
                    .and_then(|contract| contract.large_content.as_ref())
                    .ok_or_else(|| anyhow::anyhow!(
                        "external content `{}` names a large manifest without a signed large-content grant",
                        declaration.id
                    ))?;
                let ceiling = grant
                    .max_total_bytes
                    .unwrap_or(ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES);
                if large_total > ceiling {
                    anyhow::bail!(
                        "large-content realizations exceed the signed {ceiling}-byte grant"
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn retained_realization_set(
    state: &AppState,
    declarations: &[ExternalContentDeclaration],
) -> anyhow::Result<RealizedExternalContentSet> {
    let authority = pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let mut realized = Vec::with_capacity(declarations.len());
    for declaration in declarations {
        let digest = declaration.digest.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "locator-free external content `{}` has no retained digest",
                declaration.id
            )
        })?;
        let value = cas.get_object(digest)?.ok_or_else(|| {
            anyhow::anyhow!("retained external-content manifest disappeared during validation")
        })?;
        let (entry_count, total_bytes) = match value.get("kind").and_then(Value::as_str) {
            Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
                let manifest =
                    ryeos_state::objects::ExternalContentManifestObject::from_value(&value)?;
                (manifest.entry_count, manifest.total_bytes)
            }
            Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
                let manifest =
                    ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&value)?;
                (manifest.entry_count, manifest.total_bytes)
            }
            Some(other) => {
                anyhow::bail!("retained external-content manifest has unsupported kind `{other}`")
            }
            None => anyhow::bail!("retained external-content manifest is untyped"),
        };
        realized.push(RealizedExternalContent {
            id: declaration.id.clone(),
            kind: declaration.kind,
            mode: declaration.mode,
            manifest_hash: digest.to_owned(),
            entry_count,
            total_bytes,
            mount_root: declaration.mount_root,
            mount: declaration.mount.clone(),
        });
    }
    RealizedExternalContentSet::new(realized)
}

fn preview_retained_external_content(
    state: &AppState,
    contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
    declaration: &ExternalContentDeclaration,
) -> anyhow::Result<(Option<String>, Option<String>, &'static str, bool)> {
    if declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned {
        anyhow::bail!(
            "locator-free external content `{}` is not pinned",
            declaration.id
        );
    }
    let digest = declaration.digest.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "locator-free external content `{}` has no retained digest",
            declaration.id
        )
    })?;
    let consumer = consumer_authority(resolution, subject_resolution_authority, logical_project)?;
    let authority = pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let Some(value) = cas.get_object(digest)? else {
        return Ok((None, None, "missing_manifest", false));
    };
    match value.get("kind").and_then(Value::as_str) {
        Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
            let verified = ryeos_state::VerifiedExternalContentClosure::load(&cas, digest)?;
            if declaration.kind == ExternalContentKind::File
                && !verified.manifest().is_file_shaped()
            {
                anyhow::bail!(
                    "external content `{}` declares a file but manifest {digest} is not file-shaped",
                    declaration.id
                );
            }
        }
        Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
            if contract
                .and_then(|contract| contract.large_content.as_ref())
                .is_none()
            {
                anyhow::bail!(
                    "external content `{}` names a large manifest without a signed large-content grant",
                    declaration.id
                );
            }
            let manifest = ryeos_state::objects::load_if_large_content_manifest(&cas, digest)?
                .ok_or_else(|| anyhow::anyhow!("large-content manifest changed kind"))?;
            if declaration.kind == ExternalContentKind::File && !manifest.is_file_shaped() {
                anyhow::bail!(
                    "external content `{}` declares a file but manifest {digest} is not file-shaped",
                    declaration.id
                );
            }
            let store = authority.large_object_store()?;
            for entry in &manifest.entries {
                if entry.file_sha256.is_some() {
                    store.verify_manifest_commitment(entry)?;
                }
            }
            let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                [digest.to_owned()],
                state
                    .node_policy
                    .require::<NodeObjectClosurePolicy>()?
                    .closure_limits()?,
            )?;
            if !closure.is_complete() {
                anyhow::bail!("large-content realization closure is incomplete");
            }
        }
        Some(other) => anyhow::bail!(
            "external content `{}` manifest {digest} has unsupported kind `{other}`",
            declaration.id
        ),
        None => anyhow::bail!(
            "external content `{}` manifest {digest} is untyped",
            declaration.id
        ),
    }
    let binding = crate::operator_external_content::active_binding_from_store(
        &state.state_store,
        &cas,
        digest,
        &consumer,
        state.identity.fingerprint(),
    )?;
    drop(guard);
    match binding {
        Some((binding_digest, binding)) => {
            crate::operator_external_content::require_current_binding_authorizer(state, &binding)?;
            Ok((Some(digest.to_owned()), Some(binding_digest), "ready", true))
        }
        None => Ok((Some(digest.to_owned()), None, "missing_binding", false)),
    }
}

impl AdmittedExternalRealizations {
    pub fn finalization_evidence(&self) -> (&ExternalRealizationProof, &dyn RealizationStore) {
        (&self.proof, &self.store)
    }

    pub fn into_publication(mut self) -> Option<PendingCasPublication> {
        self.publication.take()
    }
}

/// Re-prove an already sealed realization using retained stores only.
pub fn recover_external_realizations(
    state: &AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<Option<AdmittedExternalRealizations>> {
    let standing = standing_slots(resolution)?;
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
    else {
        if let Some(slot) = standing.first() {
            return Err(crate::operator_external_content::product_composition::standing_realization_refused(
                crate::operator_external_content::product_composition::STANDING_REALIZATION_SET_MISSING,
                format!(
                    "recovered launch records a standing realization of slot `{}` of `{}` but no realized set",
                    slot.declaration.id, slot.runtime_ref
                ),
            ));
        }
        return Ok(None);
    };
    let realized = RealizedExternalContentSet::from_value(value)?;
    // Every pinned slot the standing record names must be in the stored set,
    // exactly; the stored set is re-proved below and nothing is sealed again.
    for slot in &standing {
        let declaration = &slot.declaration;
        let present = realized.iter().any(|entry| {
            entry.id == declaration.id
                && entry.mode == declaration.mode
                && Some(entry.manifest_hash.as_str()) == declaration.digest.as_deref()
                && entry.kind == declaration.kind
                && entry.mount_root == declaration.mount_root
                && entry.mount == declaration.mount
        });
        if !present {
            return Err(crate::operator_external_content::product_composition::standing_realization_refused(
                crate::operator_external_content::product_composition::STANDING_REALIZATION_SET_INCOMPLETE,
                format!(
                    "recovered realized set lacks the standing realization of slot `{}` of `{}`",
                    declaration.id, slot.runtime_ref
                ),
            ));
        }
    }
    let store = ExternalRealizationStore::new(
        pinned_state_authority(state)?,
        state
            .node_policy
            .require::<NodeObjectClosurePolicy>()?
            .closure_limits()?,
    );
    let proof = ryeos_engine::external_realization::prove_external_realizations(realized, &store)?;
    Ok(Some(AdmittedExternalRealizations {
        proof,
        store,
        publication: None,
    }))
}

/// Admit the effective declaration list and project its retained realization
/// into the reserved composed-derived slot.
pub fn admit_external_realizations(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    inherited: Option<&RealizedExternalContentSet>,
) -> anyhow::Result<Option<AdmittedExternalRealizations>> {
    let mut publication = None;
    let mut admitted = admit_external_realizations_in_publication(
        state,
        engine,
        kind,
        resolution,
        roots,
        subject_resolution_authority,
        inherited,
        &mut publication,
    )?;
    if let Some(admitted) = admitted.as_mut() {
        admitted.publication = publication;
    }
    Ok(admitted)
}

pub fn admit_external_realizations_in_publication(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    inherited: Option<&RealizedExternalContentSet>,
    publication: &mut Option<PendingCasPublication>,
) -> anyhow::Result<Option<AdmittedExternalRealizations>> {
    let contract = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.external_content_contract());
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)?;
    let standing = standing_slots(resolution)?;
    // A launch whose root declares nothing still realizes its runtime's pinned
    // slots, so a root with no declarations does not skip this admission.
    let declarations = ryeos_engine::external_content::effective_external_content_declarations(
        resolution, contract, declarer,
    )?;
    let declarations = match declarations {
        Some(declarations) => declarations,
        None if standing.is_empty() => {
            return inherit_external_realizations(state, resolution, inherited);
        }
        None => Vec::new(),
    };

    admit_declarations_in_publication(
        state,
        Some(engine),
        Some(roots),
        resolution,
        contract,
        declarations,
        subject_resolution_authority,
        roots.signer_project(),
        inherited,
        publication,
        kind,
        &standing,
    )
}

/// Retain only the signed literal pins of a consumer whose product slot is
/// still pending qualification. This is evidence input for an independently
/// admitted verifier, never a launchable realization of the consumer: the
/// ordinary admission path must continue to require a qualified selection.
pub(crate) fn admit_pending_consumer_literal_realizations_in_publication(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    kind: &str,
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    publication: &mut Option<PendingCasPublication>,
) -> anyhow::Result<(
    AdmittedExternalRealizations,
    Vec<ExternalContentDeclaration>,
)> {
    let contract = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.external_content_contract())
        .ok_or_else(|| anyhow::anyhow!("pending consumer has no signed content contract"))?;
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)?;
    let shape = ryeos_engine::external_content::authored_external_content_shape(
        &resolution.composed.composed,
        Some(contract),
        declarer,
    )?
    .ok_or_else(|| anyhow::anyhow!("pending consumer has no signed content shape"))?;
    if shape.product_slots.is_empty()
        || ryeos_engine::external_content::resolved_external_product_selections(resolution)?
            .is_some()
    {
        anyhow::bail!("literal-only admission requires an unselected product slot");
    }
    let declarations = ryeos_engine::external_content::external_content_declarations_for_binding(
        resolution,
        Some(contract),
        declarer,
    )?
    .ok_or_else(|| anyhow::anyhow!("pending consumer has no literal declarations"))?;
    if declarations.is_empty()
        || declarations.iter().any(|declaration| {
            declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
                || declaration.locator.is_some()
                || declaration.bundle_binary.is_some()
                || declaration.digest.is_none()
        })
    {
        anyhow::bail!("pending consumer literals must be exact retained pins");
    }
    let admitted = admit_declarations_in_publication(
        state,
        Some(engine),
        Some(roots),
        resolution,
        Some(contract),
        declarations.clone(),
        &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        roots.signer_project(),
        None,
        publication,
        kind,
        &[],
    )?
    .ok_or_else(|| anyhow::anyhow!("pending consumer produced no literal realization"))?;
    Ok((admitted, declarations))
}

/// Admit the locator-free pinned declarations of a prepared content
/// dependency. The signed launch policy supplies only mechanical ceilings;
/// manifest identity and consumer binding remain owned by the resolved item
/// and the existing external-content subsystem.
///
/// Portable does not mean projectless: a bound project item keeps the exact
/// subject generation already admitted by its outer launch. Pass that authority
/// through preview and admission; never infer it from a path, current HEAD, or
/// the installed execution dependency receiving the content. The same holds
/// for `logical_project`: the outer launch's established project identity.
pub fn admit_portable_content_dependency_in_publication(
    state: &AppState,
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
    policy: &ryeos_engine::runtime_registry::LaunchContentExternalPolicy,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
    inherited: Option<&RealizedExternalContentSet>,
    publication: &mut Option<PendingCasPublication>,
) -> anyhow::Result<AdmittedExternalRealizations> {
    let contract = policy.declaration_contract();
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)?;
    let declarations = ryeos_engine::external_content::effective_external_content_declarations(
        resolution,
        Some(&contract),
        declarer,
    )?
    .ok_or_else(|| anyhow::anyhow!("content dependency has no external_content declaration"))?;
    if declarations.is_empty()
        || declarations.iter().any(|declaration| {
            declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
                || declaration.locator.is_some()
                || declaration.bundle_binary.is_some()
                || declaration.digest.is_none()
        })
    {
        anyhow::bail!(
            "content dependency must contain at least one locator-free pinned declaration"
        );
    }
    admit_declarations_in_publication(
        state,
        None,
        None,
        resolution,
        Some(&contract),
        declarations,
        subject_resolution_authority,
        logical_project,
        inherited,
        publication,
        "content-dependency",
        &[],
    )?
    .ok_or_else(|| anyhow::anyhow!("content dependency produced no external realization"))
}

fn admit_declarations_in_publication(
    state: &AppState,
    engine: Option<&ryeos_engine::engine::Engine>,
    roots: Option<&ryeos_engine::item_resolution::ResolutionRoots>,
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
    contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    declarations: Vec<ExternalContentDeclaration>,
    subject_resolution_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    logical_project: &ryeos_engine::contracts::LogicalProject,
    inherited: Option<&RealizedExternalContentSet>,
    publication: &mut Option<PendingCasPublication>,
    diagnostic_kind: &str,
    standing: &[StandingSlot],
) -> anyhow::Result<Option<AdmittedExternalRealizations>> {
    // A declaration whose id a standing slot uses is refused before anything
    // is sealed, so no declaration can borrow the slot's authority.
    if let Some(declaration) = declarations.iter().find(|declaration| {
        standing
            .iter()
            .any(|slot| slot.declaration.id == declaration.id)
    }) {
        return Err(anyhow::Error::new(
            ryeos_engine::error::EngineError::RealizationIdDeclaredTwice {
                id: declaration.id.clone(),
            },
        ));
    }
    if publication.is_none() {
        let authority = pinned_state_authority(state)?;
        let guard = authority.acquire_shared_guard()?;
        authority.ensure_guard(&guard)?;
        let staged_roots = authority
            .require_recovery()?
            .begin_staged_cas_roots_admitted(&guard, "launch-realization")?;
        drop(guard);
        *publication = Some(PendingCasPublication::new(authority, staged_roots));
    }
    let authority = publication
        .as_ref()
        .expect("external admission initialized its publication")
        .authority()
        .try_clone()?;
    let proof_authority = authority.try_clone()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("cannot acquire CAS write permit: {error:#}"))?;
    let cas = authority.cas_store()?;
    let staged_roots = publication
        .as_mut()
        .expect("external admission initialized its publication")
        .staged_roots_mut();
    let mut budget = LaunchCaptureBudget::default();
    let mut realized =
        Vec::with_capacity(declarations.len() + inherited.map(|set| set.iter().len()).unwrap_or(0));
    let mut sink = GuardedCasBlobSink {
        guard: &guard,
        cas: &cas,
        staged_roots,
        stored_blobs: 0,
        reused_blobs: 0,
    };

    let mut content_total = 0u64;
    let mut large_total = 0u64;
    let retained_consumer = declarations
        .iter()
        .any(|declaration| declaration.locator.is_none() && declaration.bundle_binary.is_none())
        .then(|| consumer_authority(resolution, subject_resolution_authority, logical_project))
        .transpose()?;
    for declaration in &declarations {
        if declaration.mode == ryeos_engine::external_content::ExternalContentMode::Pinned
            && declaration.locator.is_none()
            && declaration.bundle_binary.is_none()
            && let Some(digest) = declaration.digest.as_deref()
            && let Some(value) = cas.get_object(digest)?
            && value.get("kind").and_then(serde_json::Value::as_str)
                == Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND)
        {
            realized.push(seal_pinned_content_realization(
                declaration,
                digest,
                &authority,
                &guard,
                &cas,
                &mut sink,
                &mut content_total,
                state,
                &SealAuthority::OperatorBinding(
                    retained_consumer
                        .as_ref()
                        .expect("locator-free declaration resolved consumer authority"),
                ),
            )?);
            continue;
        }
        if declaration.mode == ryeos_engine::external_content::ExternalContentMode::Pinned
            && declaration.locator.is_none()
            && declaration.bundle_binary.is_none()
            && let Some(digest) = declaration.digest.as_deref()
            && let Some(large_manifest) =
                ryeos_state::objects::load_if_large_content_manifest(&cas, digest)?
        {
            realized.push(seal_pinned_large_realization(
                declaration,
                digest,
                large_manifest,
                contract,
                &authority,
                &guard,
                &cas,
                &mut sink,
                &mut large_total,
                state,
                &SealAuthority::OperatorBinding(
                    retained_consumer
                        .as_ref()
                        .expect("locator-free declaration resolved consumer authority"),
                ),
            )?);
            continue;
        }

        if declaration.bundle_binary.is_some() {
            let engine = engine.ok_or_else(|| {
                anyhow::anyhow!("bundle binary admission has no engine authority")
            })?;
            let roots = roots.ok_or_else(|| {
                anyhow::anyhow!("bundle binary admission has no resolution roots")
            })?;
            let (captured, manifest) =
                capture_declared_bundle_binary(engine, roots, resolution, declaration)?;
            budget.charge_entry()?;
            budget.charge_bytes(manifest.total_bytes)?;
            let mut reader = captured.handle.stable_regular_reader_exact(
                manifest.total_bytes,
                &captured.identity.content_hash,
                MAX_CAPTURE_FILE_BYTES,
            )?;
            let mut bytes = Vec::with_capacity(manifest.total_bytes as usize);
            std::io::Read::read_to_end(&mut reader, &mut bytes)?;
            reader.finish()?;
            let outcome = cas.put_blob(&bytes)?;
            if outcome.hash != captured.identity.content_hash
                || bytes.len() as u64 != manifest.total_bytes
            {
                anyhow::bail!("signed bundle binary changed during CAS capture");
            }
            sink.staged_roots
                .protect_blob_hash_admitted(&guard, &outcome.hash)?;
            if outcome.created {
                sink.stored_blobs += 1;
            } else {
                sink.reused_blobs += 1;
            }
            let manifest_hash = sink.staged_roots.store_object_admitted(
                &guard,
                &cas,
                &serde_json::to_value(&manifest)?,
            )?;
            let verified = ryeos_state::VerifiedExternalContentClosure::load(&cas, &manifest_hash)?;
            if verified.manifest() != &manifest {
                anyhow::bail!("stored bundle binary realization differs from verified source");
            }
            realized.push(RealizedExternalContent {
                id: declaration.id.clone(),
                kind: declaration.kind,
                mode: declaration.mode,
                manifest_hash,
                entry_count: manifest.entry_count,
                total_bytes: manifest.total_bytes,
                mount_root: declaration.mount_root,
                mount: declaration.mount.clone(),
            });
            continue;
        }

        let locator = declaration.locator.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "external content `{}` has no retained manifest and no admitted source locator",
                declaration.id
            )
        })?;
        let base_path = resolve_named_root(
            engine.ok_or_else(|| anyhow::anyhow!("locator admission has no engine authority"))?,
            roots.ok_or_else(|| anyhow::anyhow!("locator admission has no resolution roots"))?,
            &locator.root,
        )?;
        let base = lillux::PinnedDirectory::open(&base_path)?.ok_or_else(|| {
            anyhow::anyhow!(
                "external content root `{}` is unavailable",
                locator.root.label()
            )
        })?;
        let policy =
            ExternalCapturePolicy::new(locator.path.clone(), state.ignore_matcher.as_ref())?;
        let manifest = ryeos_state::capture_external_content_at(
            &base,
            &locator.path,
            capture_kind(declaration.kind),
            &declaration.exclude,
            &policy,
            &mut budget,
            &mut sink,
        )?;
        let manifest_hash = sink.staged_roots.store_object_admitted(
            &guard,
            &cas,
            &serde_json::to_value(&manifest)?,
        )?;
        let verified = ryeos_state::VerifiedExternalContentClosure::load(&cas, &manifest_hash)?;
        if verified.manifest() != &manifest {
            anyhow::bail!(
                "stored external content manifest {manifest_hash} differs from its captured value"
            );
        }
        if declaration.mode == ryeos_engine::external_content::ExternalContentMode::Pinned
            && declaration.digest.as_deref() != Some(manifest_hash.as_str())
        {
            anyhow::bail!(
                "pinned external content `{}` expected {}, observed {manifest_hash}",
                declaration.id,
                declaration.digest.as_deref().unwrap_or("<missing>")
            );
        }
        realized.push(RealizedExternalContent {
            id: declaration.id.clone(),
            kind: declaration.kind,
            mode: declaration.mode,
            manifest_hash,
            entry_count: manifest.entry_count,
            total_bytes: manifest.total_bytes,
            mount_root: declaration.mount_root,
            mount: declaration.mount.clone(),
        });
    }

    // The pinned runtime slots of this launch's standing record go through the
    // same seal functions; only the binding lookup is replaced.
    for slot in standing {
        let digest = slot
            .declaration
            .digest
            .as_deref()
            .expect("a standing slot declaration is pinned to its manifest");
        let seal_authority = SealAuthority::StandingProfile(slot);
        if let Some(value) = cas.get_object(digest)?
            && value.get("kind").and_then(serde_json::Value::as_str)
                == Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND)
        {
            realized.push(seal_pinned_content_realization(
                &slot.declaration,
                digest,
                &authority,
                &guard,
                &cas,
                &mut sink,
                &mut content_total,
                state,
                &seal_authority,
            )?);
        } else if let Some(large_manifest) =
            ryeos_state::objects::load_if_large_content_manifest(&cas, digest)?
        {
            realized.push(seal_pinned_large_realization(
                &slot.declaration,
                digest,
                large_manifest,
                contract,
                &authority,
                &guard,
                &cas,
                &mut sink,
                &mut large_total,
                state,
                &seal_authority,
            )?);
        } else {
            return Err(crate::operator_external_content::product_composition::standing_realization_refused(
                crate::operator_external_content::product_composition::STANDING_REALIZATION_MANIFEST_NOT_RETAINED,
                format!(
                    "standing realization of slot `{}` of `{}` names manifest {digest}, which is not retained",
                    slot.declaration.id, slot.runtime_ref
                ),
            ));
        }
    }

    let realized = merge_child_and_inherited_realizations(realized, inherited)?;
    resolution.composed.derived.insert(
        ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
        realized.to_value()?,
    );
    let store = ExternalRealizationStore::new(
        proof_authority,
        state
            .node_policy
            .require::<NodeObjectClosurePolicy>()?
            .closure_limits()?,
    );
    let proof = ryeos_engine::external_realization::prove_external_realizations(realized, &store)?;
    let (stored_blobs, reused_blobs) = sink.counts();
    tracing::info!(
        kind = diagnostic_kind,
        declaration_count = declarations.len(),
        stored_blobs,
        reused_blobs,
        "admitted external content realization"
    );
    drop(_permit);
    drop(guard);

    Ok(Some(AdmittedExternalRealizations {
        proof,
        store,
        publication: None,
    }))
}

/// A child must admit its own declaration before it can execute a realization
/// command. The parent can already carry those exact bytes for the graph; keep
/// one retained identity in that case, while refusing any same-id disagreement.
fn merge_child_and_inherited_realizations(
    mut child: Vec<RealizedExternalContent>,
    inherited: Option<&RealizedExternalContentSet>,
) -> anyhow::Result<RealizedExternalContentSet> {
    if let Some(inherited) = inherited {
        for parent in inherited.iter() {
            match child.iter().find(|entry| entry.id == parent.id) {
                Some(entry) if entry == parent => {}
                Some(_) => anyhow::bail!(
                    "child external realization `{}` conflicts with inherited identity",
                    parent.id
                ),
                None => child.push(parent.clone()),
            }
        }
    }
    RealizedExternalContentSet::new(child)
}

#[cfg(test)]
mod merge_realization_tests {
    use super::*;
    use ryeos_engine::external_content::ExternalContentMode;
    use ryeos_state::objects::ExternalContentMountRoot;

    fn entry(id: &str, hash: char) -> RealizedExternalContent {
        RealizedExternalContent {
            id: id.into(),
            kind: ExternalContentKind::Tree,
            mode: ExternalContentMode::Pinned,
            manifest_hash: hash.to_string().repeat(64),
            entry_count: 1,
            total_bytes: 42,
            mount_root: ExternalContentMountRoot::ExecutionRuntime,
            mount: id.into(),
        }
    }

    #[test]
    fn exact_child_declaration_reuses_inherited_realization_once() {
        let parent = RealizedExternalContentSet::new(vec![
            entry("platform", 'a'),
            entry("registry-inputs", 'b'),
        ])
        .unwrap();
        let merged =
            merge_child_and_inherited_realizations(vec![entry("platform", 'a')], Some(&parent))
                .unwrap();
        assert_eq!(merged, parent);
    }

    #[test]
    fn conflicting_child_identity_cannot_shadow_inherited_realization() {
        let parent = RealizedExternalContentSet::new(vec![entry("platform", 'a')]).unwrap();
        let error =
            merge_child_and_inherited_realizations(vec![entry("platform", 'b')], Some(&parent))
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("conflicts with inherited identity")
        );
    }

    #[test]
    fn same_manifest_cannot_hide_other_inherited_identity_changes() {
        let original = entry("platform", 'a');
        let parent = RealizedExternalContentSet::new(vec![original.clone()]).unwrap();
        for change in [
            |value: &mut RealizedExternalContent| value.kind = ExternalContentKind::File,
            |value: &mut RealizedExternalContent| value.mode = ExternalContentMode::Captured,
            |value: &mut RealizedExternalContent| value.entry_count += 1,
            |value: &mut RealizedExternalContent| value.total_bytes += 1,
            |value: &mut RealizedExternalContent| {
                value.mount_root = ExternalContentMountRoot::Project
            },
            |value: &mut RealizedExternalContent| value.mount = "other-location".into(),
        ] {
            let mut changed = original.clone();
            change(&mut changed);
            let error =
                merge_child_and_inherited_realizations(vec![changed], Some(&parent)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("conflicts with inherited identity")
            );
        }
    }

    #[test]
    fn distinct_child_mount_overlap_remains_forbidden() {
        let parent = RealizedExternalContentSet::new(vec![entry("platform", 'a')]).unwrap();
        for mount in ["platform", "platform/nested"] {
            let mut child = entry("different", 'b');
            child.mount = mount.into();
            assert!(merge_child_and_inherited_realizations(vec![child], Some(&parent)).is_err());
        }
        let mut inherited_child = entry("nested", 'a');
        inherited_child.mount = "platform/nested".into();
        let parent = RealizedExternalContentSet::new(vec![inherited_child]).unwrap();
        assert!(
            merge_child_and_inherited_realizations(vec![entry("platform", 'b')], Some(&parent))
                .is_err()
        );
    }

    #[test]
    fn child_duplicate_ids_remain_invalid_with_or_without_inheritance() {
        let parent = RealizedExternalContentSet::new(vec![entry("platform", 'a')]).unwrap();
        for inherited in [None, Some(&parent)] {
            assert!(
                merge_child_and_inherited_realizations(
                    vec![entry("platform", 'a'), entry("platform", 'a')],
                    inherited,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn disjoint_child_and_inherited_realizations_are_both_retained() {
        let parent = RealizedExternalContentSet::new(vec![entry("platform", 'a')]).unwrap();
        let child = entry("new-input", 'b');
        assert_eq!(
            merge_child_and_inherited_realizations(vec![child.clone()], Some(&parent)).unwrap(),
            RealizedExternalContentSet::new(vec![entry("platform", 'a'), child.clone()]).unwrap()
        );
        assert_eq!(
            merge_child_and_inherited_realizations(vec![child.clone()], None).unwrap(),
            RealizedExternalContentSet::new(vec![child]).unwrap()
        );
    }
}

fn seal_pinned_content_realization(
    declaration: &ExternalContentDeclaration,
    digest: &str,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    cas: &lillux::CasStore,
    sink: &mut GuardedCasBlobSink<'_>,
    content_total: &mut u64,
    state: &AppState,
    seal_authority: &SealAuthority<'_>,
) -> anyhow::Result<RealizedExternalContent> {
    require_seal_authority(state, cas, declaration, digest, seal_authority)?;
    if declaration.locator.is_some() || declaration.bundle_binary.is_some() {
        anyhow::bail!(
            "external content `{}` must bind retained bytes without a live locator",
            declaration.id
        );
    }
    let verified = ryeos_state::VerifiedExternalContentClosure::load(cas, digest)?;
    let manifest = verified.manifest();
    if declaration.kind == ExternalContentKind::File && !manifest.is_file_shaped() {
        anyhow::bail!(
            "external content `{}` declares a file but manifest {digest} is not file-shaped",
            declaration.id
        );
    }
    *content_total = content_total
        .checked_add(manifest.total_bytes)
        .ok_or_else(|| anyhow::anyhow!("external-content realization byte total overflow"))?;
    if *content_total > ryeos_state::objects::MAX_EXTERNAL_CONTENT_TOTAL_BYTES {
        anyhow::bail!("retained content realizations exceed the content-tier launch bound");
    }
    authority.ensure_guard(guard)?;
    sink.staged_roots.protect_cas_closure_admitted(
        guard,
        std::iter::once(digest),
        verified.verified_blob_sizes().keys().map(String::as_str),
    )?;
    Ok(RealizedExternalContent {
        id: declaration.id.clone(),
        kind: declaration.kind,
        mode: declaration.mode,
        manifest_hash: digest.to_owned(),
        entry_count: manifest.entry_count,
        total_bytes: manifest.total_bytes,
        mount_root: declaration.mount_root,
        mount: declaration.mount.clone(),
    })
}

fn inherit_external_realizations(
    state: &AppState,
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
    inherited: Option<&RealizedExternalContentSet>,
) -> anyhow::Result<Option<AdmittedExternalRealizations>> {
    let Some(inherited) = inherited else {
        return Ok(None);
    };
    let realized = inherited.clone();
    resolution.composed.derived.insert(
        ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
        realized.to_value()?,
    );
    let store = ExternalRealizationStore::new(
        pinned_state_authority(state)?,
        state
            .node_policy
            .require::<NodeObjectClosurePolicy>()?
            .closure_limits()?,
    );
    let proof = ryeos_engine::external_realization::prove_external_realizations(realized, &store)?;
    Ok(Some(AdmittedExternalRealizations {
        proof,
        store,
        publication: None,
    }))
}

struct ExternalRealizationStore {
    authority: ryeos_state::PinnedStateAuthority,
    // Retain the selected node's admitted budget across the engine's
    // meaning-blind proof interface. Never substitute closure defaults here.
    closure_limits: ryeos_state::object_closure::ObjectClosureLimits,
}

impl ExternalRealizationStore {
    fn new(
        authority: ryeos_state::PinnedStateAuthority,
        closure_limits: ryeos_state::object_closure::ObjectClosureLimits,
    ) -> Self {
        Self {
            authority,
            closure_limits,
        }
    }
}

impl RealizationStore for ExternalRealizationStore {
    fn realization_available(&self, manifest_hash: &str) -> anyhow::Result<bool> {
        let guard = self.authority.acquire_shared_guard()?;
        self.authority.ensure_guard(&guard)?;
        let cas = self.authority.cas_store()?;
        if let Some(manifest) =
            ryeos_state::objects::load_if_large_content_manifest(&cas, manifest_hash)?
        {
            let store = self.authority.large_object_store()?;
            for entry in &manifest.entries {
                if entry.file_sha256.is_some() {
                    store.verify_manifest_commitment(entry)?;
                }
            }
            let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                [manifest_hash.to_owned()],
                self.closure_limits,
            )?;
            if !closure.is_complete() {
                anyhow::bail!("large-content realization closure is incomplete");
            }
            return Ok(true);
        }
        ryeos_state::VerifiedExternalContentClosure::load(&cas, manifest_hash).map(|_| true)
    }
}

struct GuardedCasBlobSink<'a> {
    guard: &'a ryeos_state::CasMutationGuard,
    cas: &'a lillux::CasStore,
    staged_roots: &'a mut ryeos_state::StagedCasRootLease,
    stored_blobs: usize,
    reused_blobs: usize,
}

impl GuardedCasBlobSink<'_> {
    fn counts(&self) -> (usize, usize) {
        (self.stored_blobs, self.reused_blobs)
    }
}

impl ExternalContentBlobSink for GuardedCasBlobSink<'_> {
    fn store_file(
        &mut self,
        file: std::fs::File,
        path: &str,
        expected_size: u64,
    ) -> anyhow::Result<(String, u64)> {
        if expected_size > MAX_CAPTURE_FILE_BYTES {
            anyhow::bail!("external content file {path} exceeds {MAX_CAPTURE_FILE_BYTES} bytes");
        }
        let outcome = self.cas.put_blob_from_open_regular_bounded(
            file,
            Path::new(path),
            MAX_CAPTURE_FILE_BYTES,
        )?;
        self.staged_roots
            .protect_blob_hash_admitted(self.guard, &outcome.hash)?;
        if outcome.created {
            self.stored_blobs += 1;
        } else {
            self.reused_blobs += 1;
        }
        Ok((outcome.hash, outcome.size))
    }
}

fn seal_pinned_large_realization(
    declaration: &ExternalContentDeclaration,
    digest: &str,
    manifest: ryeos_state::objects::ExternalLargeContentManifestObject,
    contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    cas: &lillux::CasStore,
    sink: &mut GuardedCasBlobSink<'_>,
    large_total: &mut u64,
    state: &AppState,
    seal_authority: &SealAuthority<'_>,
) -> anyhow::Result<RealizedExternalContent> {
    let grant = contract
        .and_then(|contract| contract.large_content.as_ref())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "external content `{}` names a large manifest without a signed large-content grant",
                declaration.id
            )
        })?;
    require_seal_authority(state, cas, declaration, digest, seal_authority)?;
    if declaration.locator.is_some() || declaration.bundle_binary.is_some() {
        anyhow::bail!(
            "external content `{}` must bind large bytes from the retained store, not a live locator",
            declaration.id
        );
    }
    *large_total = large_total
        .checked_add(manifest.total_bytes)
        .ok_or_else(|| anyhow::anyhow!("large-content realization byte total overflow"))?;
    let ceiling = grant
        .max_total_bytes
        .unwrap_or(ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES);
    if *large_total > ceiling {
        anyhow::bail!("large-content realizations exceed the signed {ceiling}-byte grant");
    }
    if declaration.kind == ExternalContentKind::File && !manifest.is_file_shaped() {
        anyhow::bail!(
            "external content `{}` declares a file but manifest {digest} is not file-shaped",
            declaration.id
        );
    }
    let store = authority.large_object_store()?;
    for entry in &manifest.entries {
        if entry.file_sha256.is_some() {
            store.verify_manifest_commitment(entry)?;
        }
    }
    let stored = sink
        .staged_roots
        .store_object_admitted(guard, cas, &manifest.to_value()?)?;
    if stored != digest {
        anyhow::bail!("large-content manifest {digest} re-stored as {stored}");
    }
    Ok(RealizedExternalContent {
        id: declaration.id.clone(),
        kind: declaration.kind,
        mode: declaration.mode,
        manifest_hash: digest.to_owned(),
        entry_count: manifest.entry_count,
        total_bytes: manifest.total_bytes,
        mount_root: declaration.mount_root,
        mount: declaration.mount.clone(),
    })
}

fn resolve_named_root(
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    root: &ExternalContentRoot,
) -> anyhow::Result<std::path::PathBuf> {
    match root {
        ExternalContentRoot::ProjectFiles => roots
            .authoritative_root(
                &ryeos_engine::contracts::ItemSourceRoot::Project,
                ItemSpace::Project,
                None,
            )
            .map_err(|error| {
                anyhow::anyhow!("project_files root authority is unavailable: {error}")
            })?
            .content_root
            .clone()
            .ok_or_else(|| anyhow::anyhow!("project_files root has no content authority")),
        ExternalContentRoot::NodeFiles => engine
            .node_config_root()
            .ok_or_else(|| anyhow::anyhow!("node_files root authority is unavailable")),
        ExternalContentRoot::Bundle(name) => roots
            .authoritative_bundle(name)
            .map_err(|error| {
                anyhow::anyhow!("bundle:{name} root authority is unavailable: {error}")
            })?
            .content_root
            .clone()
            .ok_or_else(|| anyhow::anyhow!("bundle:{name} root has no content authority")),
    }
}

/// Resolve a bundle-owned binary through the installed bundle's signed
/// executor manifest, then construct the same one-file realization used by a
/// descriptor-relative file capture. The sealed descriptor is the only source
/// subsequently copied into CAS; no live bundle path is reopened.
fn capture_declared_bundle_binary(
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    declaration: &ExternalContentDeclaration,
) -> anyhow::Result<(
    ryeos_engine::binary_resolver::CapturedExecutable,
    ryeos_state::objects::ExternalContentManifestObject,
)> {
    let (ryeos_engine::contracts::ItemSourceRoot::Bundle { name }, ItemSpace::Bundle) =
        (&resolution.root.source_root, resolution.root.source_space)
    else {
        anyhow::bail!("bundle binary source requires exact declaring bundle authority");
    };
    let binary_ref = declaration
        .bundle_binary
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("bundle binary source selector is absent"))?;
    let root = resolve_named_root(engine, roots, &ExternalContentRoot::Bundle(name.clone()))?;
    let captured = ryeos_engine::binary_resolver::capture_bundle_binary_ref(
        binary_ref,
        &root,
        &engine.node_trust_store,
    )?;
    if Some(captured.identity.signer_fingerprint.as_str())
        != resolution.root.signer_fingerprint.as_deref()
    {
        anyhow::bail!("bundle binary signer differs from its declaring item signer");
    }
    let observation = captured.handle.regular_file_observation()?;
    let manifest = ryeos_state::external_content::single_file_manifest_from_verified_blob(
        &captured.identity.content_hash,
        observation.size(),
        0o755,
    )?;
    Ok((captured, manifest))
}

fn capture_kind(kind: ExternalContentKind) -> ExternalContentCaptureKind {
    match kind {
        ExternalContentKind::Tree => ExternalContentCaptureKind::Tree,
        ExternalContentKind::File => ExternalContentCaptureKind::File,
    }
}

fn pinned_state_authority(state: &AppState) -> anyhow::Result<ryeos_state::PinnedStateAuthority> {
    state.state_store.pinned_state_authority()
}

#[cfg(test)]
mod consumer_authority_tests {
    use super::*;
    use ryeos_engine::contracts::{ItemSourceRoot, SubjectResolutionAuthority};
    use ryeos_engine::resolution::{
        KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor, TrustClass,
    };

    #[test]
    fn exact_consumer_projection_preserves_source_presence_and_rejects_malformed_evidence() {
        let mut resolution = ResolutionOutput {
            root: ResolvedAncestor {
                requested_id: "project/build".into(),
                resolved_ref: "tool:project/build".into(),
                source_path: "/fixture/.ryeos/tools/project/build.yaml".into(),
                source_space: ItemSpace::Project,
                source_root: ItemSourceRoot::Project,
                trust_class: TrustClass::TrustedProject,
                signer_fingerprint: Some("a".repeat(64)),
                alias_resolution: None,
                added_by: ResolutionStepName::PipelineInit,
                raw_content: String::new(),
                source_content_digest: "b".repeat(64),
                raw_content_digest: "c".repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: Default::default(),
            effective_trust_class: TrustClass::TrustedProject,
            composed: KindComposedView::identity(serde_json::json!({
                "executor_id": "@subprocess",
                "config": {"command": "realization:platform/bin/compiler"}
            })),
        };
        let generation = SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "d".repeat(64),
        };
        let project: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap();
        let stated = ryeos_engine::contracts::LogicalProject::Stated(project.clone());
        let absent = ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
        );
        let project_product =
            ryeos_state::objects::ExternalContentConsumerAuthority::project_product(
                project.clone(),
            );
        // An unselected project consumer binds to the established project
        // identity, whatever its generation; an absent identity is a typed
        // refusal and never falls back to the snapshot.
        assert_eq!(
            consumer_authority(&resolution, &generation, &stated).unwrap(),
            project_product
        );
        assert_eq!(
            consumer_authority(&resolution, &SubjectResolutionAuthority::LiveFs, &stated).unwrap(),
            project_product
        );
        let refused = consumer_authority(&resolution, &generation, &absent).unwrap_err();
        let refused = refused
            .downcast_ref::<ExternalContentProjectIdentityAbsent>()
            .unwrap();
        assert_eq!(refused.consumer_ref, "tool:project/build");
        assert_eq!(
            refused.reason,
            ryeos_engine::contracts::LogicalProjectAbsence::NotStated
        );
        assert_eq!(refused.code(), "external_content_project_identity_absent");
        let declarative = generation_scoped_consumer_authority(&resolution, &generation).unwrap();
        assert!(declarative.source_closure().is_none());
        assert!(
            generation_scoped_consumer_authority(&resolution, &SubjectResolutionAuthority::LiveFs)
                .is_err()
        );
        let source = ryeos_state::objects::EffectiveSourceClosureProjection {
            schema: ryeos_state::objects::EFFECTIVE_SOURCE_BINDING_SCHEMA,
            binding_hash: "e".repeat(64),
            content_manifest_hash: "f".repeat(64),
            owner_key: "1".repeat(64),
            file_count: 1,
            total_bytes: 1,
        };
        resolution.composed.derived.insert(
            ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY.to_owned(),
            serde_json::to_value(&source).unwrap(),
        );
        let source_owning = generation_scoped_consumer_authority(&resolution, &generation).unwrap();
        assert_eq!(source_owning.source_closure(), Some(&source));
        assert_ne!(source_owning, declarative);
        // A new source closure keeps the project-product authority.
        assert_eq!(
            consumer_authority(&resolution, &generation, &stated).unwrap(),
            project_product
        );

        resolution.root.source_space = ItemSpace::Bundle;
        resolution.root.source_root = ItemSourceRoot::Bundle {
            name: "knowledge".into(),
        };
        resolution.root.trust_class = TrustClass::TrustedBundle;
        // The outer execution generation can be pinned while this declaration-
        // bearing consumer remains bundle-owned. Project relationship/product
        // evidence is retained by the separate selection/binding contract; it
        // must not rename literal bundle pins into a generation-specific
        // consumer that managed bundle activation can never satisfy.
        let bundle_under_pinned_context =
            consumer_authority(&resolution, &generation, &stated).unwrap();
        assert!(matches!(
            bundle_under_pinned_context,
            ryeos_state::objects::ExternalContentConsumerAuthority::InstalledBundle { .. }
        ));
        assert!(
            bundle_under_pinned_context.source_closure().is_none(),
            "bundle source closure is authorized by installed bundle identity, not copied into project authority"
        );
        assert!(matches!(
            consumer_authority(
                &resolution,
                &SubjectResolutionAuthority::Projectless,
                &absent
            )
            .unwrap(),
            ryeos_state::objects::ExternalContentConsumerAuthority::InstalledBundle { .. }
        ));

        resolution
            .composed
            .derived
            .remove(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY);

        let mut project_contributor = resolution.root.clone();
        project_contributor.source_space = ItemSpace::Project;
        project_contributor.source_root = ItemSourceRoot::Project;
        project_contributor.trust_class = TrustClass::TrustedProject;
        project_contributor.resolved_ref = "config:project/relationship".into();
        resolution.ancestors.push(project_contributor);
        assert_eq!(
            consumer_authority(&resolution, &generation, &stated).unwrap(),
            project_product
        );
        assert!(
            consumer_authority(&resolution, &generation, &absent)
                .unwrap_err()
                .downcast_ref::<ExternalContentProjectIdentityAbsent>()
                .is_some()
        );
        let project_composed_bundle =
            generation_scoped_consumer_authority(&resolution, &generation).unwrap();
        assert!(matches!(
            project_composed_bundle,
            ryeos_state::objects::ExternalContentConsumerAuthority::PinnedProject { .. }
        ));
        assert!(
            generation_scoped_consumer_authority(
                &resolution,
                &SubjectResolutionAuthority::Projectless
            )
            .is_err()
        );
        resolution.ancestors.clear();

        // A completed product projection whose relationship resolved from
        // project space is generation-scoped even when every executable
        // source contributor remains bundle-owned. Keep this fixture a
        // closed, valid projection so the assertion covers the
        // effective-definition identity path rather than mere key presence.
        let selections = serde_json::json!({
            "runtime": {
                "schema": ryeos_state::external_content::products::composition::RESOLVED_EXTERNAL_PRODUCT_SELECTION_SCHEMA,
                "declaration_id": "runtime",
                "relationship_name": "runtime_to_worker",
                "relationship_ref": "config:fixture/recipe",
                "relationship_raw_content_digest": "2".repeat(64),
                "relationship_project_dependent": true,
                "relationship": {
                    "name": "runtime_to_worker",
                    "producer": {
                        "canonical_ref": "graph:fixture/build",
                        "recipe_binding": "product_recipe",
                        "product_name": "runtime",
                        "parameters": {}
                    },
                    "consumer": {
                        "canonical_ref": "tool:project/build",
                        "declaration_id": "runtime"
                    },
                    "required_product": {
                        "shape": "tree",
                        "storage": "content",
                        "bounds": {
                            "maximum_entries": 8,
                            "maximum_depth": 4,
                            "maximum_file_bytes": 1024,
                            "maximum_total_bytes": 4096
                        }
                    },
                    "qualification": {"policy_ref": null, "required_claims": []}
                },
                "witness_hash": "3".repeat(64),
                "witness_source": {"kind": "local_capture"},
                "witness_coordinate": {
                    "owner_principal": format!("fp:{}", "4".repeat(64)),
                    "chain_root_id": "T-root",
                    "thread_id": "T-terminal",
                    "recipe_binding": "product_recipe",
                    "product_name": "runtime"
                },
                "qualification": null, "remote_testimony": null,
                "producer": {
                    "canonical_ref": "graph:fixture/build",
                    "effective_definition_digest": "5".repeat(64),
                    "exact_program_hash": "6".repeat(64),
                    "producer_project_snapshot_hash": "7".repeat(64),
                    "launch_authority_digest": "8".repeat(64),
                    "admitted_parameters_digest": ryeos_state::objects::canonical_value_digest(&serde_json::json!({})).unwrap()
                },
                "owner_principal": format!("fp:{}", "4".repeat(64)),
                "consumer_source": {
                    "kind": "installed_bundle",
                    "consumer_ref": "tool:project/build",
                    "publisher_fingerprint": "a".repeat(64)
                },
                "pre_selection_effective_definition_digest": "9".repeat(64),
                "manifest_hash": "1".repeat(64),
                "manifest_kind": ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
                "declaration": {
                    "id": "runtime",
                    "kind": "tree",
                    "manifest_hash": "1".repeat(64),
                    "mount_root": "project",
                    "mount": "environment/runtime"
                }
            }
        });
        resolution.composed.derived.insert(
            ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY.to_owned(),
            selections,
        );
        resolution.ancestors.clear();
        // A selected-product consumer stays generation-scoped whatever the
        // established project identity is.
        for logical_project in [&stated, &absent] {
            assert!(matches!(
                consumer_authority(&resolution, &generation, logical_project).unwrap(),
                ryeos_state::objects::ExternalContentConsumerAuthority::PinnedProject { .. }
            ));
        }
        assert!(
            consumer_authority(
                &resolution,
                &SubjectResolutionAuthority::Projectless,
                &stated
            )
            .is_err()
        );
        // The same selection with a bundle-owned relationship does not make
        // the consumer project-dependent: installed-bundle authority under a
        // pinned generation and projectless alike, so a binding made
        // projectless authorises the pinned launch.
        let mut bundle_owned = resolution
            .composed
            .derived
            .get(ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY)
            .cloned()
            .unwrap();
        bundle_owned["runtime"]["relationship_project_dependent"] = serde_json::json!(false);
        resolution.composed.derived.insert(
            ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY.to_owned(),
            bundle_owned,
        );
        let pinned_launch = consumer_authority(&resolution, &generation, &stated).unwrap();
        let projectless = consumer_authority(
            &resolution,
            &SubjectResolutionAuthority::Projectless,
            &absent,
        )
        .unwrap();
        assert!(matches!(
            pinned_launch,
            ryeos_state::objects::ExternalContentConsumerAuthority::InstalledBundle { .. }
        ));
        assert_eq!(pinned_launch, projectless);
        resolution
            .composed
            .derived
            .remove(ryeos_engine::external_content::EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY);

        resolution.root.source_space = ItemSpace::Project;
        resolution.root.source_root = ItemSourceRoot::Project;
        resolution.root.trust_class = TrustClass::TrustedProject;
        resolution.composed.derived.insert(
            ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY.to_owned(),
            Value::Null,
        );
        assert!(generation_scoped_consumer_authority(&resolution, &generation).is_err());
    }

    #[test]
    fn project_contributor_predicate_covers_root_ancestor_and_referenced_arms() {
        let bundle = || ResolvedAncestor {
            requested_id: "fixture/recipe".into(),
            resolved_ref: "config:fixture/recipe".into(),
            source_path: "/fixture/.ryeos/config/fixture/recipe.yaml".into(),
            source_space: ItemSpace::Bundle,
            source_root: ItemSourceRoot::Bundle {
                name: "fixture".into(),
            },
            trust_class: TrustClass::TrustedBundle,
            signer_fingerprint: Some("a".repeat(64)),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: String::new(),
            source_content_digest: "b".repeat(64),
            raw_content_digest: "c".repeat(64),
        };
        let project = || {
            let mut item = bundle();
            item.source_space = ItemSpace::Project;
            item.source_root = ItemSourceRoot::Project;
            item.trust_class = TrustClass::TrustedProject;
            item
        };
        let resolution = |root: ResolvedAncestor| ResolutionOutput {
            root,
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: Default::default(),
            effective_trust_class: TrustClass::TrustedBundle,
            composed: KindComposedView::identity(serde_json::json!({})),
        };
        assert!(!resolution_has_project_contributor(&resolution(bundle())));
        // Root arm: the relationship itself resolved from project space.
        assert!(resolution_has_project_contributor(&resolution(project())));
        // Root arm by source root alone.
        let mut by_root = bundle();
        by_root.source_root = ItemSourceRoot::Project;
        assert!(resolution_has_project_contributor(&resolution(by_root)));
        let mut with_ancestor = resolution(bundle());
        with_ancestor.ancestors.push(project());
        assert!(resolution_has_project_contributor(&with_ancestor));
        let mut with_reference = resolution(bundle());
        with_reference.referenced_items.push(project());
        assert!(resolution_has_project_contributor(&with_reference));
    }
}

#[cfg(test)]
mod content_contract_tests {
    use super::*;

    #[test]
    fn retained_content_target_totals_enforce_the_combined_ordinary_tier() {
        let root = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(root.path().join("cas"));
        // Manifest-only budget test: actual payload verification is owned by
        // realization admission, not this aggregate-metadata check.
        let bytes = 25 * 1024 * 1024;
        let manifest =
            ryeos_state::objects::ExternalContentManifestObject::from_value(&serde_json::json!({
            "schema":ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
                "kind":ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
                "entry_count":6, "total_bytes":6 * bytes,
                "entries":(0..6).map(|i| serde_json::json!({
                    "path":format!("file-{i}"), "kind":"file", "mode":420,
                    "blob_hash":"a".repeat(64), "size":bytes
                })).collect::<Vec<_>>()
            }))
            .unwrap();
        let hash = cas
            .store_object(&serde_json::to_value(&manifest).unwrap())
            .unwrap();
        let declaration = |id| {
            serde_json::from_value::<ExternalContentDeclaration>(serde_json::json!({
                "id":id, "kind":"tree", "mode":"pinned", "digest":hash,
                "mount_root":"project", "mount":id
            }))
            .unwrap()
        };
        let own = declaration("own");
        let contributed = declaration("contributed");
        validate_retained_declaration_totals_with_cas(&cas, None, std::slice::from_ref(&own))
            .unwrap();
        validate_retained_declaration_totals_with_cas(
            &cas,
            None,
            std::slice::from_ref(&contributed),
        )
        .unwrap();
        assert!(
            validate_retained_declaration_totals_with_cas(&cas, None, &[own, contributed])
                .unwrap_err()
                .to_string()
                .contains("content-tier launch bound")
        );
    }

    #[test]
    fn retained_content_target_totals_require_a_large_grant_even_for_tiny_payloads() {
        let root = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(root.path().join("cas"));
        let blob = cas.store_blob(b"x").unwrap();
        let manifest = ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&serde_json::json!({
            "schema":ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA,
            "kind":ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
            "entry_count":1, "total_bytes":1,
            "entries":[{"path":"content", "kind":"file", "mode":420, "blob_hash":blob, "size":1}]
        })).unwrap();
        let hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
        let declaration = |id: &str| {
            serde_json::from_value::<ExternalContentDeclaration>(serde_json::json!({
                "id":id, "kind":"file", "mode":"pinned", "digest":hash,
                "mount_root":"project", "mount":id
            }))
            .unwrap()
        };
        let first = declaration("first");
        let mut contract = ryeos_engine::kind_registry::KindExternalContentDecl {
            realization_derived: "effective_external_realizations".into(),
            allowed_roots: vec![],
            allowed_mount_roots: vec![ryeos_state::objects::ExternalContentMountRoot::Project],
            max_declarations: 8,
            large_content: None,
        };
        let check = |contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
                     declarations: &[ExternalContentDeclaration]| {
            validate_retained_declaration_totals_with_cas(&cas, contract, declarations)
        };
        assert!(
            check(None, std::slice::from_ref(&first))
                .unwrap_err()
                .to_string()
                .contains("without a signed large-content grant")
        );
        assert!(check(Some(&contract), std::slice::from_ref(&first)).is_err());
        contract.large_content = Some(ryeos_engine::kind_registry::KindLargeContentGrant {
            max_total_bytes: Some(1),
        });
        check(Some(&contract), std::slice::from_ref(&first)).unwrap();
        let combined = [first, declaration("second")];
        assert!(
            check(Some(&contract), &combined)
                .unwrap_err()
                .to_string()
                .contains("exceed the signed 1-byte grant")
        );
        contract.large_content.as_mut().unwrap().max_total_bytes = None;
        check(Some(&contract), &combined).unwrap();
    }
}

#[cfg(test)]
mod content_binding_missing_tests {
    use super::*;

    fn preview() -> ExternalContentValidationPreview {
        let declaration = |id: &str, status: &str| ExternalContentPinPreview {
            id: id.to_owned(),
            expected_digest: Some("e".repeat(64)),
            observed_digest: Some("e".repeat(64)),
            binding_digest: None,
            status: status.to_owned(),
        };
        ExternalContentValidationPreview {
            declarations: vec![
                declaration("checker-runtime", "missing_binding"),
                declaration("subject", "ready"),
                declaration("checker-code", "missing_manifest"),
            ],
            ready_for_admission: false,
        }
    }

    #[test]
    fn missing_binding_refusal_names_each_declaration_and_the_cure() {
        let consumer = ryeos_state::objects::ExternalContentConsumerAuthority::pinned_project(
            "tool:codex/qualification/consumer-runtime-verifier".to_owned(),
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            None,
        )
        .unwrap();
        let missing = ContentBindingMissing::from_preview(&consumer, &preview());
        assert_eq!(missing.code(), "content_binding_missing");
        assert_eq!(
            missing.project_snapshot_hash.as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(
            missing.effective_consumer_digest.as_deref(),
            Some("c".repeat(64).as_str())
        );
        let message = missing.to_string();
        assert!(message.contains("checker-runtime (missing_binding)"));
        assert!(message.contains("checker-code (missing_manifest)"));
        assert!(!message.contains("subject (ready)"));
        assert!(message.contains(&format!(
            "ryeos external-content bindings tool:codex/qualification/consumer-runtime-verifier pinned_project {}",
            "b".repeat(64)
        )));
        assert!(message.contains("ryeos external-content rebind <prior-binding-hash>"));

        // Wrapped in context by any caller, it still reaches the service
        // boundary as a typed 409 carrying every declaration.
        let error = anyhow::Error::new(missing).context("qualification preparation");
        let Some(crate::handler_error::HandlerError::Structured { code, status, body }) =
            crate::handler_error::extract_handler_error(&error)
        else {
            panic!("missing content binding must stay typed");
        };
        assert_eq!(code, "content_binding_missing");
        assert_eq!(status, 409);
        assert_eq!(body["declarations"].as_array().unwrap().len(), 3);
        assert_eq!(body["project_snapshot_hash"], "b".repeat(64));
    }

    #[test]
    fn project_product_refusal_names_one_bind_per_missing_manifest() {
        let project: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap();
        let consumer = ryeos_state::objects::ExternalContentConsumerAuthority::project_product(
            project.clone(),
        );
        let missing = ContentBindingMissing::from_preview(&consumer, &preview());
        assert_eq!(missing.consumer_ref, project.to_string());
        assert_eq!(
            missing.project_identity.as_deref(),
            Some(project.to_string().as_str())
        );
        assert!(missing.project_snapshot_hash.is_none());
        assert!(missing.effective_consumer_digest.is_none());
        let fix = missing.fix();
        assert!(fix.contains(&format!("project_product --project-identity {project}")));
        assert!(fix.contains(&"e".repeat(64)));
        assert!(!fix.contains("rebind"));

        let unavailable = ExternalContentBindingUnavailable {
            manifest_hash: "e".repeat(64),
            consumer_ref: project.to_string(),
            project: Some(project.clone()),
        };
        assert_eq!(
            unavailable.fix(),
            format!(
                "stage the content, then run `ryeos --no-project external-content bind <staging-id> <request-digest> {} project_product --project-identity {project}` once to bind this product for every revision of the project",
                "e".repeat(64)
            )
        );
    }

    #[test]
    fn installed_bundle_refusal_names_the_installed_inventory() {
        let consumer = ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
            "worker:provider/hosted".to_owned(),
            "a".repeat(64),
        )
        .unwrap();
        let missing = ContentBindingMissing::from_preview(&consumer, &preview());
        assert!(missing.project_snapshot_hash.is_none());
        assert!(
            missing.fix().contains(
                "ryeos external-content bindings worker:provider/hosted installed_bundle"
            )
        );
    }
}

#[cfg(test)]
mod standing_seal_tests {
    use super::*;
    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
    use ryeos_engine::external_content::{
        EXTERNAL_RUNTIME_STANDING_REALIZATIONS_DERIVED_KEY, ExternalContentMode,
        StandingRuntimeRealization, StandingRuntimeRealizations, StandingRuntimeSource,
        standing_realization_key,
    };
    use ryeos_engine::resolution::{
        KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor, TrustClass,
    };
    use ryeos_state::objects::ExternalContentMountRoot;

    const RUNTIME: &str = "tool:ryeos/core/runtimes/python/function";

    fn pinned(manifest: &str) -> StandingRuntimeSource {
        StandingRuntimeSource::Pinned {
            acceptance_hash: "1".repeat(64),
            manifest_hash: manifest.to_owned(),
            qualification_hash: "3".repeat(64),
            product_witness_hash: "4".repeat(64),
            entry_digest: "5".repeat(64),
            generation_digest: "6".repeat(64),
            kind: ExternalContentKind::Tree,
            mount_root: ExternalContentMountRoot::ExecutionRuntime,
            mount: "python".to_owned(),
        }
    }

    /// A Python tool with no `external_content` of its own.
    fn tool_resolution(standing: Option<StandingRuntimeSource>) -> ResolutionOutput {
        let mut resolution = ResolutionOutput {
            root: ResolvedAncestor {
                requested_id: "tool:project/script".to_owned(),
                resolved_ref: "tool:project/script".to_owned(),
                source_path: "/diagnostic/script.yaml".into(),
                source_space: ItemSpace::Bundle,
                source_root: ItemSourceRoot::Project,
                trust_class: TrustClass::TrustedBundle,
                signer_fingerprint: Some("a".repeat(64)),
                alias_resolution: None,
                added_by: ResolutionStepName::PipelineInit,
                raw_content: "fixture".to_owned(),
                source_content_digest: "b".repeat(64),
                raw_content_digest: "c".repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: Default::default(),
            effective_trust_class: TrustClass::TrustedBundle,
            composed: KindComposedView::identity(serde_json::json!({})),
        };
        if let Some(source) = standing {
            let record = StandingRuntimeRealizations::new(std::collections::BTreeMap::from([(
                standing_realization_key(RUNTIME, "python"),
                StandingRuntimeRealization { source },
            )]))
            .unwrap();
            resolution.composed.derived.insert(
                EXTERNAL_RUNTIME_STANDING_REALIZATIONS_DERIVED_KEY.to_owned(),
                record.to_value().unwrap(),
            );
        }
        resolution
    }

    #[test]
    fn a_tool_with_no_external_content_realizes_its_pinned_runtime_slot_by_the_standing_record() {
        let manifest = "a".repeat(64);
        let resolution = tool_resolution(Some(pinned(&manifest)));
        let slots = standing_slots(&resolution).unwrap();
        assert_eq!(slots.len(), 1);
        let slot = &slots[0];
        assert_eq!(slot.runtime_ref, RUNTIME);
        assert_eq!(slot.generation_digest, "6".repeat(64));
        assert_eq!(slot.declaration.id, "python");
        assert_eq!(slot.declaration.mode, ExternalContentMode::Pinned);
        assert_eq!(slot.declaration.digest.as_deref(), Some(manifest.as_str()));
        assert!(slot.declaration.locator.is_none());
        // The declaration the record built is the one it covers.
        require_declaration_is_standing_slot(slot, &slot.declaration, &manifest).unwrap();
    }

    #[test]
    fn host_and_missing_records_admit_nothing() {
        assert!(
            standing_slots(&tool_resolution(Some(StandingRuntimeSource::Host)))
                .unwrap()
                .is_empty()
        );
        assert!(standing_slots(&tool_resolution(None)).unwrap().is_empty());
    }

    #[test]
    fn a_standing_seal_on_a_generation_no_longer_applied_is_a_typed_refusal() {
        use crate::operator_external_content::product_composition::{
            STANDING_REALIZATION_GENERATION_CHANGED, StandingRealizationRefused,
        };
        let manifest = "a".repeat(64);
        let slots = standing_slots(&tool_resolution(Some(pinned(&manifest)))).unwrap();
        let slot = &slots[0];
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = crate::state::test_support::build(root.path()).unwrap();
        assert_ne!(
            slot.generation_digest,
            state.node_policy.generation_digest()
        );
        let cas = lillux::CasStore::new(root.path().join("cas"));
        let error = require_seal_authority(
            &state,
            &cas,
            &slot.declaration,
            &manifest,
            &SealAuthority::StandingProfile(slot),
        )
        .unwrap_err();
        let refused = StandingRealizationRefused::find(&error).expect("a typed standing refusal");
        assert_eq!(refused.code(), STANDING_REALIZATION_GENERATION_CHANGED);
        assert!(error.to_string().contains("no longer applied"), "{error}");
    }

    #[test]
    fn the_standing_record_covers_no_other_declaration() {
        let manifest = "a".repeat(64);
        let slots = standing_slots(&tool_resolution(Some(pinned(&manifest)))).unwrap();
        let slot = &slots[0];
        // The root declaring the standing manifest under its own id.
        let mut root = slot.declaration.clone();
        root.id = "root_python".to_owned();
        assert!(require_declaration_is_standing_slot(slot, &root, &manifest).is_err());
        // The same id and manifest at another mount.
        let mut moved = slot.declaration.clone();
        moved.mount = "elsewhere".to_owned();
        assert!(require_declaration_is_standing_slot(slot, &moved, &manifest).is_err());
        // The same id with another manifest.
        let mut other = slot.declaration.clone();
        other.digest = Some("b".repeat(64));
        assert!(require_declaration_is_standing_slot(slot, &other, &"b".repeat(64)).is_err());
        // A manifest hash that is not the record's.
        assert!(
            require_declaration_is_standing_slot(slot, &slot.declaration, &"b".repeat(64)).is_err()
        );
    }
}
