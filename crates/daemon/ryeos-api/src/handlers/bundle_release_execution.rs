//! Internal execution primitives shared by release and authority-calibration flows.
//!
//! These helpers retain the normal pinned-project admission, terminal product
//! acceptance, and qualification-publication gates.  Callers select a purpose-
//! owned Graph and recipes; they cannot inject accepted evidence directly.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::Context as _;
use ryeos_app::{handler_context::HandlerContext, state::AppState};
use serde_json::Value;
use serde_json::json;

/// Stable code for a per-release recipe that resolved to bytes other than the
/// ones the publisher authorized.
pub(crate) const RELEASE_RECIPE_DIGEST_MISMATCH_CODE: &str = "release_recipe_digest_mismatch";

/// A per-release recipe's identity is its ref plus its raw content digest. The
/// ref names a project-space item, so a file planted at the same ref with other
/// bytes resolves here and must be refused before it is trusted or used.
fn ensure_recipe_matches_authorized_digest(
    recipe_ref: &ryeos_engine::canonical_ref::CanonicalRef,
    resolved_raw_digest: &str,
    expected_raw_digest: &str,
    message: &str,
) -> anyhow::Result<()> {
    if resolved_raw_digest == expected_raw_digest {
        return Ok(());
    }
    let mut refusal = ryeos_app::handler_error::typed_refusal(
        RELEASE_RECIPE_DIGEST_MISMATCH_CODE,
        409,
        format!(
            "{message}: `{recipe_ref}` resolved to {resolved_raw_digest}, expected {expected_raw_digest}"
        ),
    );
    if let ryeos_app::handler_error::HandlerError::Structured { body, .. } = &mut refusal {
        body["item_ref"] = json!(recipe_ref.to_string());
        body["resolved_raw_digest"] = json!(resolved_raw_digest);
        body["expected_raw_digest"] = json!(expected_raw_digest);
    }
    Err(anyhow::Error::new(refusal))
}

/// An immutable release source tree backed by ryeos's verified ProjectSnapshot
/// materialization authority. No VCS serialization or mutable pathname is an
/// identity boundary.
#[derive(Debug)]
pub(crate) struct ReleaseSourceGeneration {
    materialization: Arc<ryeos_state::PinnedProjectMaterialization>,
    project_identity: PathBuf,
    authoritative_root: Arc<tempfile::TempDir>,
}

impl ReleaseSourceGeneration {
    pub(crate) fn from_materialization(
        materialization: ryeos_state::PinnedProjectMaterialization,
        effective_root: &Path,
        project_identity: PathBuf,
        expected_snapshot_hash: &str,
    ) -> anyhow::Result<Self> {
        materialization.ensure_path_binding()?;
        anyhow::ensure!(
            materialization.snapshot_hash() == expected_snapshot_hash,
            "release source materialization names another ryeos ProjectSnapshot"
        );
        anyhow::ensure!(
            materialization.owns_path(effective_root)?,
            "release source materialization does not own the effective project root"
        );
        let materialization = Arc::new(materialization);
        let authoritative_root = Arc::new(
            tempfile::Builder::new()
                .prefix("ryeos-release-source-")
                .tempdir()?,
        );
        copy_authoritative_tree(&materialization, authoritative_root.path())?;
        Ok(Self {
            materialization,
            project_identity,
            authoritative_root,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        self.authoritative_root.path()
    }

    pub(crate) fn project_identity(&self) -> &Path {
        &self.project_identity
    }

    /// The ryeos ProjectSnapshot this source generation materializes.
    pub(crate) fn source_snapshot_hash(&self) -> &str {
        self.materialization.snapshot_hash()
    }

    pub(crate) fn project_content(
        &self,
    ) -> &dyn ryeos_engine::project_content::AuthoritativeProjectContent {
        self.materialization.as_ref()
    }

    pub(crate) fn authority(&self) -> RetainedReleaseSourceAuthority {
        RetainedReleaseSourceAuthority::new(
            Arc::clone(&self.materialization),
            self.project_identity.clone(),
            Arc::clone(&self.authoritative_root),
        )
    }

    pub(crate) fn signed_recipe(&self, relative: &str) -> anyhow::Result<(String, String)> {
        let bytes = self
            .materialization
            .authoritative_file_bounded(relative, 256 * 1024)?
            .context("fixed recipe is absent from immutable source generation")?;
        let signed = String::from_utf8(bytes).context("fixed release recipe is not UTF-8")?;
        let (body, signature) =
            lillux::signature::strip_canonical_signature_with_envelope(&signed, "#", None, false)?;
        anyhow::ensure!(signature.is_some(), "fixed release recipe is unsigned");
        Ok((signed, lillux::signature::content_hash(&body)))
    }

    fn materialize_with_recipe_overlay(
        &self,
        signed_build_recipe: &str,
        build_recipe_filename: &str,
        build_recipe_must_match_source: bool,
        capture_recipe_filename: &str,
        signed_capture_recipe: Option<&str>,
    ) -> anyhow::Result<tempfile::TempDir> {
        let workspace = tempfile::Builder::new()
            .prefix("ryeos-bundle-release-")
            .tempdir()?;
        copy_authoritative_tree(&self.materialization, workspace.path())?;
        let mut directory = workspace.path().to_path_buf();
        for component in [
            ".ryeos",
            "config",
            ryeos_bundle::RELEASE_EXECUTION_NAMESPACE,
        ] {
            directory.push(component);
            match fs::symlink_metadata(&directory) {
                Ok(metadata) => anyhow::ensure!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "release recipe overlay crosses an unsafe source entry"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&directory)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        for (name, contents) in [
            (build_recipe_filename, Some(signed_build_recipe)),
            (capture_recipe_filename, signed_capture_recipe),
        ] {
            let Some(contents) = contents else { continue };
            anyhow::ensure!(
                Path::new(name)
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_))),
                "release recipe overlay filename is unsafe"
            );
            let recipe_path = directory.join(name);
            if build_recipe_must_match_source && name == build_recipe_filename {
                let archived =
                    lillux::read_regular_file_bounded_no_follow(&recipe_path, 256 * 1024)
                        .context("read fixed recipe from immutable source generation")?;
                anyhow::ensure!(
                    archived == contents.as_bytes(),
                    "fixed release recipe differs from the immutable source generation"
                );
            }
            if let Ok(metadata) = fs::symlink_metadata(&recipe_path) {
                anyhow::ensure!(
                    metadata.is_file() && !metadata.file_type().is_symlink(),
                    "release recipe overlay collides with a non-regular source entry"
                );
            }
            lillux::atomic_write_private(&recipe_path, contents.as_bytes())?;
        }
        Ok(workspace)
    }
}

#[derive(Debug)]
pub(crate) struct RetainedReleaseSourceAuthority {
    inner: ryeos_app::bundle_publication::admitted_build::PinnedProjectSourceSnapshotAuthority,
    authoritative_root: Arc<tempfile::TempDir>,
}

impl RetainedReleaseSourceAuthority {
    fn new(
        materialization: Arc<ryeos_state::PinnedProjectMaterialization>,
        project_identity: PathBuf,
        authoritative_root: Arc<tempfile::TempDir>,
    ) -> Self {
        Self {
            inner: ryeos_app::bundle_publication::admitted_build::PinnedProjectSourceSnapshotAuthority::new(
                materialization,
                project_identity,
            ),
            authoritative_root,
        }
    }
}

impl ryeos_app::bundle_publication::admitted_build::BundleSourceSnapshotAuthority
    for RetainedReleaseSourceAuthority
{
    fn authoritative_project_root(&self) -> &Path {
        self.authoritative_root.path()
    }

    fn verify_project_snapshot(
        &self,
        project_path: &Path,
        source_snapshot_hash: &str,
    ) -> anyhow::Result<()> {
        self.inner
            .verify_project_snapshot(project_path, source_snapshot_hash)
    }
}

fn copy_authoritative_tree(
    source: &ryeos_state::PinnedProjectMaterialization,
    destination: &Path,
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    const MAX_ENTRIES: usize = 100_000;
    const MAX_FILE_BYTES: u64 = 268_435_456;
    const MAX_TOTAL_BYTES: u64 = 4_294_967_296;
    let mut total = 0_u64;
    for (relative, file) in source.authoritative_entries(MAX_ENTRIES)? {
        anyhow::ensure!(
            file.size <= MAX_FILE_BYTES,
            "release source member is oversized"
        );
        total = total
            .checked_add(file.size)
            .context("release source size overflow")?;
        anyhow::ensure!(
            total <= MAX_TOTAL_BYTES,
            "release source exceeds its size bound"
        );
        let bytes = source
            .authoritative_file_bounded(&relative, MAX_FILE_BYTES)?
            .context("authoritative release source file disappeared")?;
        let target = destination.join(&relative);
        let parent = target
            .parent()
            .context("release source file has no parent")?;
        fs::create_dir_all(parent)?;
        lillux::atomic_write_private(&target, &bytes)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(file.normalized_mode))?;
    }
    Ok(())
}

pub(crate) struct PinnedGraphExecution {
    pub graph_ref: &'static str,
    pub source_generation: Arc<ReleaseSourceGeneration>,
    pub signed_build_recipe: String,
    pub build_recipe_filename: &'static str,
    pub build_recipe_must_match_source: bool,
    pub capture_recipe_filename: &'static str,
    pub signed_capture_recipe: Option<String>,
    pub recipe_ref: &'static str,
    pub expected_recipe_raw_digest: String,
    pub parameters: Value,
    pub product_selections:
        Vec<ryeos_state::external_content::products::composition::ProductSelectionInput>,
    pub pre_minted_thread_id: Option<String>,
}

pub(crate) fn pinned_release_execution_policy() -> ryeos_app::execution_policy::ExecutionPolicy {
    let mut policy = ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
        ryeos_app::execution_policy::ExecutionResponse::Wait,
    );
    policy.ownership = ryeos_app::execution_policy::ExecutionOwnership::RequestScoped;
    policy.recovery = ryeos_app::execution_policy::ExecutionRecovery::None;
    policy.environment = ryeos_app::execution_policy::ExecutionEnvironmentPolicy::None;
    policy
}

/// Refuse a producer whose captured product would be unselectable by the
/// recipe's own relationship. This is an early consistency check, not recipe
/// signature verification or retained producer admission; both still run.
fn verify_recipe_producer_parameters(
    signed_recipe: &str,
    producer_ref: &str,
    parameters: &Value,
) -> anyhow::Result<bool> {
    let recipe: Value = serde_yaml::from_str(signed_recipe)?;
    let relationships: ryeos_state::external_content::products::composition::ProductRelationships =
        serde_json::from_value(
            recipe
                .get("product_relationships")
                .context("release recipe omits product relationships")?
                .clone(),
        )?;
    relationships.validate()?;
    let parameters_digest = ryeos_state::objects::canonical_value_digest(parameters)?;
    let mut matched = false;
    for relationship in &relationships.relationships {
        if relationship.producer.canonical_ref == producer_ref {
            matched = true;
            anyhow::ensure!(
                relationship.producer.admitted_parameters_digest()? == parameters_digest,
                "release recipe relationship `{}` does not bind the exact producer parameters for {producer_ref}; refusing production before capture/consumer handoff",
                relationship.name,
            );
        }
    }
    Ok(matched)
}

/// Release producer Graphs delegate one exact product-bearing action. Read
/// that action from the verified effective definition instead of inferring a
/// Tool name from the Graph ref or granting its children inherited authority.
fn selected_release_graph_child(graph: &Value) -> anyhow::Result<String> {
    let nodes = graph
        .pointer("/config/nodes")
        .and_then(Value::as_object)
        .context("release Graph has no nodes")?;
    let mut selected = None;
    for node in nodes.values() {
        let Some(action) = node.get("action") else {
            continue;
        };
        let selections = action
            .get("product_selections")
            .context("release Graph action omits child product selections")?;
        anyhow::ensure!(
            selections == "${inputs.child_product_selections}",
            "release Graph child does not bind its exact selected products"
        );
        let child = action
            .get("item_id")
            .and_then(Value::as_str)
            .context("release Graph selected child has no item ref")?;
        anyhow::ensure!(
            child.starts_with("tool:"),
            "release Graph selected child must be a Tool"
        );
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(child)?;
        anyhow::ensure!(
            canonical.to_string() == child && canonical.suffix.is_none(),
            "release Graph selected child must be an exact canonical Tool ref"
        );
        anyhow::ensure!(
            selected.replace(child.to_owned()).is_none(),
            "release Graph has more than one selected child"
        );
    }
    selected.context("release Graph has no selected child Tool")
}

async fn compose_pinned_release_consumer(
    state: Arc<AppState>,
    context: HandlerContext,
    consumer_ref: String,
    snapshot_hash: String,
    selections: Vec<ryeos_state::external_content::products::composition::ProductSelection>,
    maximum_bytes: u64,
) -> anyhow::Result<()> {
    let composition = ryeos_app::external_content::product_composition::ComposeRetainedProductsRequest {
        consumer_ref,
        project_context: Some(
            ryeos_app::external_content::product_composition::ProductCompositionProjectContext {
                snapshot_hash,
            },
        ),
        selections,
        maximum_bytes,
    };
    let preparation_state = Arc::clone(&state);
    let preparation_context = context.clone();
    let preparation_request = composition.clone();
    let qualification_project_context_resolver =
        super::qualification_project_context::resolver(state.as_ref());
    let (prepared, imported) = tokio::task::spawn_blocking(move || {
        let mut prepared =
            ryeos_executor::execution::project_source::prepare_external_product_consumer(
                &preparation_state,
                &preparation_request,
                &preparation_context,
                &format!("pinned-release-products-{}", uuid::Uuid::new_v4()),
                // The release source is the caller's own pushed head; the
                // preparation proves it so before it resolves anything.
                ryeos_executor::execution::snapshot_reach::PinnedSnapshotNaming::CurrentHeadOfCaller,
            )?;
        let imported = prepared.select_and_import_products(
            preparation_state,
            preparation_context,
            &preparation_request,
            Some(qualification_project_context_resolver),
        )?;
        anyhow::Ok((prepared, imported))
    })
    .await
    .context("pinned release product composition worker stopped")??;
    ryeos_app::external_content::product_composition::compose_selected_products(
        state,
        context,
        composition,
        prepared.resolution(),
        imported,
    )
    .await?;
    Ok(())
}

/// What the thread store says about a release run's root thread, followed
/// through its continuation successors.
pub(crate) fn release_run_root_thread(
    state: &AppState,
    root_thread_id: &str,
) -> anyhow::Result<ryeos_app::bundle_publication::release_records::RunRootThread> {
    ryeos_app::bundle_publication::release_records::release_run_root_thread(
        &state.threads,
        root_thread_id,
    )
}

pub(crate) async fn execute_pinned_graph(
    request: PinnedGraphExecution,
    context: HandlerContext,
    state: Arc<AppState>,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        context.verified,
        "bundle release execution requires an authenticated caller"
    );
    let PinnedGraphExecution {
        graph_ref,
        source_generation,
        signed_build_recipe,
        build_recipe_filename,
        build_recipe_must_match_source,
        capture_recipe_filename,
        signed_capture_recipe,
        recipe_ref,
        expected_recipe_raw_digest,
        mut parameters,
        product_selections,
        pre_minted_thread_id,
    } = request;
    let product_selections =
        ryeos_state::external_content::products::composition::canonicalize_product_selection_inputs(
            product_selections,
        )?;
    if graph_ref.starts_with("graph:") {
        let object = parameters
            .as_object_mut()
            .context("release Graph parameters must be an object")?;
        let exact_selections = serde_json::to_value(&product_selections)?;
        if let Some(supplied) = object.get("child_product_selections") {
            anyhow::ensure!(
                supplied == &exact_selections,
                "release Graph child selections differ from exact root selections"
            );
        } else {
            object.insert("child_product_selections".to_owned(), exact_selections);
        }
    }
    let mut producer_bound =
        verify_recipe_producer_parameters(&signed_build_recipe, graph_ref, &parameters)?;
    if let Some(recipe) = &signed_capture_recipe {
        producer_bound |= verify_recipe_producer_parameters(recipe, graph_ref, &parameters)?;
    }
    anyhow::ensure!(
        !graph_ref.starts_with("graph:") || producer_bound,
        "release producer has no exact recipe relationship"
    );
    let workspace = tokio::task::spawn_blocking(move || {
        source_generation.materialize_with_recipe_overlay(
            &signed_build_recipe,
            build_recipe_filename,
            build_recipe_must_match_source,
            capture_recipe_filename,
            signed_capture_recipe.as_deref(),
        )
    })
    .await
    .context("release execution project materializer stopped")??;

    let policy = pinned_release_execution_policy();
    policy.validate()?;
    let project_source =
        ryeos_executor::execution::project_source::ProjectSource::CaptureLiveFullProject;
    let mut project_ctx =
        crate::routes::response_modes::execute_mode::resolve_project_context_off_thread(
            crate::routes::response_modes::execute_mode::ResolveProjectContextRequest {
                state: state.as_ref().clone(),
                source: project_source.clone(),
                project_path: workspace.path().to_path_buf(),
                principal_id: context.fingerprint.clone(),
                checkout_id: format!("bundle-release-{}", uuid::Uuid::new_v4()),
                pinned_realization: Some(
                    ryeos_executor::execution::project_source::PinnedContextRealization::Cow,
                ),
                normalization: crate::routes::response_modes::execute_mode::ProjectRootNormalization::CanonicalizeLive,
                launch_timings: None, reach: ryeos_executor::execution::snapshot_reach::ReachInput::NotNamed,
            },
        )
        .await
        .map_err(|error| anyhow::anyhow!("capture release execution project: {error}"))?;
    let resolved = crate::routes::response_modes::execute_mode::resolve_execution_contract(
        &policy,
        &project_source,
        &project_ctx,
        // A captured source tree, run as a pinned generation: no live root.
        None,
        None,
        None,
        &context.fingerprint,
        &context.scopes,
        context.caller_grant.as_ref(),
        &state,
    )?;
    let effective_path = project_ctx.effective_path.clone();
    let site_id = state.threads.site_id().to_owned();
    let plan_ctx = ryeos_engine::contracts::PlanContext {
        logical_project: resolved.provenance.signer_project(),
        requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: context.fingerprint.clone(),
                scopes: context.scopes.clone(),
            },
        ),
        project_context: ryeos_engine::contracts::ProjectContext::LocalPath {
            path: effective_path.clone(),
        },
        subject_resolution_authority: resolved.provenance.subject_resolution_authority(),
        current_site_id: site_id.clone(),
        origin_site_id: context.execution_origin(&site_id),
        execution_hints: Default::default(),
        scheduled_fire: None,
        validate_only: false,
    };
    let recipe_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(recipe_ref)?;
    let resolved_recipe = project_ctx.request_engine.resolve(&plan_ctx, &recipe_ref)?;
    ensure_recipe_matches_authorized_digest(
        &recipe_ref,
        &resolved_recipe.raw_content_digest,
        &expected_recipe_raw_digest,
        "admitted native build recipe differs from publisher-authorized bytes",
    )?;
    project_ctx
        .request_engine
        .verify(&plan_ctx, resolved_recipe)
        .context("publisher-authorized native build recipe is not trusted")?;
    if !product_selections.is_empty() {
        let child_consumer_ref = if graph_ref.starts_with("graph:") {
            let graph = project_ctx.request_engine.effective_item(
                ryeos_engine::engine::EffectiveItemRequest {
                    logical_project: plan_ctx.logical_project.clone(),
                    item_ref: ryeos_engine::canonical_ref::CanonicalRef::parse(graph_ref)?,
                    expected_kind: None,
                    project_root: Some(effective_path.clone()),
                    subject_resolution_authority: plan_ctx.subject_resolution_authority.clone(),
                },
            )?;
            anyhow::ensure!(graph.trusted, "selected release Graph is not trusted");
            Some(selected_release_graph_child(&graph.composed_value)?)
        } else {
            None
        };
        let mut selections = product_selections
            .iter()
            .map(|input| match &input.target {
                ryeos_state::external_content::products::composition::ProductSelectionTarget::Root {} => {
                    Ok(input.selection.clone())
                }
                _ => anyhow::bail!(
                    "pinned release execution only admits root product selections"
                ),
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        selections.sort_by(|left, right| left.declaration_id.cmp(&right.declaration_id));
        let snapshot_hash = project_ctx
            .snapshot_hash
            .clone()
            .context("pinned release product composition lost its captured snapshot")?;
        let maximum_bytes = state
            .node_policy
            .require::<
                ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord,
            >()?
            .limits
            .max_total_bytes;
        // A Graph's selected realizations are not execution authority for its
        // child Tool. Bind the signed child independently against this same
        // recipe-overlay generation before either launch can use the bytes.
        if let Some(child) = child_consumer_ref {
            compose_pinned_release_consumer(
                Arc::clone(&state),
                context.clone(),
                child,
                snapshot_hash.clone(),
                selections.clone(),
                maximum_bytes,
            )
            .await?;
        }
        compose_pinned_release_consumer(
            Arc::clone(&state),
            context.clone(),
            graph_ref.to_owned(),
            snapshot_hash,
            selections,
            maximum_bytes,
        )
        .await?;
    }
    let exec_ctx = ryeos_executor::executor::ExecutionContext {
        principal_fingerprint: context.fingerprint.clone(),
        caller_scopes: context.scopes.clone(),
        caller_grant: None,
        engine: Arc::clone(&project_ctx.request_engine),
        plan_ctx,
        requested_call: None,
        disclosure_class: ryeos_app::operator_authority::disclosure_class_for(&state, &context),
        handler_dispatch_refs: Vec::new(),
    };
    let acting_principal = context.fingerprint.clone();
    // The run record names the pre-minted root thread before the launch's
    // first step, so every step's outputs are rooted by it from the start.
    let root_thread_id =
        pre_minted_thread_id.unwrap_or_else(ryeos_app::thread_lifecycle::new_thread_id);
    let run_records =
        ryeos_app::bundle_publication::release_records::ReleaseRecordStore::for_app_root(
            &state.config.app_root,
        );
    let run_id = run_records.begin_run(
        ryeos_app::bundle_publication::release_records::PINNED_RELEASE_RUN_OPERATION,
        &root_thread_id,
        context.invoking_chain_root(),
    )?;
    let dispatch_request = ryeos_executor::dispatch::DispatchRequest {
        launch_mode: "wait",
        target_site_id: None,
        validate_only: false,
        params: parameters,
        ref_bindings: Default::default(),
        product_selections,
        acting_principal: &acting_principal,
        run_owner: None,
        project_path: &effective_path,
        provenance: resolved.provenance,
        lifecycle_authority: resolved.lifecycle_authority,
        launch_timings: None,
        original_root_kind: if graph_ref.starts_with("tool:") {
            "tool"
        } else {
            "graph"
        },
        pre_minted_thread_id: Some(root_thread_id.clone()),
        usage_subject: None,
        usage_subject_asserted_by: None,
        previous_thread_id: None,
        initial_facets: Default::default(),
        root_admission: None,
        root_dispatch_evidence: None,
        parent_execution_context: None,
        effect_authority: None,
    };
    let result = ryeos_executor::dispatch::dispatch_with_handler_context(
        graph_ref,
        context,
        &dispatch_request,
        &exec_ctx,
        &state,
    )
    .await
    .map_err(|error| anyhow::anyhow!("{graph_ref} dispatch failed: {error}"))
    .and_then(|envelope| {
        normalize_retained_dispatch_terminal(
            envelope,
            dispatch_request.pre_minted_thread_id.as_deref(),
            |thread_id| {
                let thread = state
                    .threads
                    .get_thread(thread_id)?
                    .context("release dispatch thread is absent from retained state")?;
                Ok(state
                    .threads
                    .build_execute_result(thread_id)?
                    .map(|terminal| (thread.status, terminal)))
            },
        )
    });
    // The record goes terminal when its root thread does. A thread still
    // unfinished here leaves the record open for startup reconciliation.
    let error = result.as_ref().err().map(|error| format!("{error:#}"));
    if let Err(record_error) = release_run_root_thread(&state, &root_thread_id).and_then(|thread| {
        run_records.close_run_from_thread(&run_id, thread, None, error.as_deref())
    }) {
        tracing::error!(
            operation_id = %run_id,
            error = %format!("{record_error:#}"),
            "failed to close the pinned release run record"
        );
    }
    // Captured roots outlive dispatch publication and no longer.
    drop(project_ctx.take_captured_generation());
    drop(workspace);
    result
}

/// Capture the exact signed release overlay, then let the dedicated
/// qualification owner reserve, preflight, seal and dispatch its read-only
/// verifier. The captured generation stays rooted until accepted handoff.
pub(crate) async fn execute_protected_qualification(
    request: PinnedGraphExecution,
    witness_hash: String,
    relationship_name: String,
    context: HandlerContext,
    state: Arc<AppState>,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        context.verified,
        "bundle qualification requires an authenticated caller"
    );
    let PinnedGraphExecution {
        graph_ref,
        source_generation,
        signed_build_recipe,
        build_recipe_filename,
        build_recipe_must_match_source,
        capture_recipe_filename,
        signed_capture_recipe,
        recipe_ref,
        expected_recipe_raw_digest,
        parameters,
        product_selections,
        pre_minted_thread_id,
    } = request;
    anyhow::ensure!(
        graph_ref.starts_with("tool:"),
        "release qualification requires a Tool"
    );
    anyhow::ensure!(
        parameters == json!({}),
        "release qualification parameters belong to signed policy"
    );
    anyhow::ensure!(
        pre_minted_thread_id.is_none(),
        "protected qualification reserves its own thread"
    );
    let product_selections = ryeos_state::external_content::products::composition::canonicalize_product_selection_inputs(product_selections)?;
    let full_product_selections = product_selections.clone();
    let complete_selections = product_selections
        .iter()
        .map(|input| input.selection.clone())
        .collect::<Vec<_>>();
    let mut auxiliary_product_selections = Vec::new();
    let mut subject_count = 0;
    for input in product_selections {
        anyhow::ensure!(matches!(&input.target, ryeos_state::external_content::products::composition::ProductSelectionTarget::Root {}), "release qualification requires Root selections");
        // The protected owner derives the actual subject slot from the signed
        // policy. This only removes the one unqualified captured witness that
        // the release stage supplied; every other slot remains explicit.
        if input.selection.witness_hash == witness_hash
            && matches!(&input.selection.witness_source, ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {})
            && input.selection.qualification_hash.is_none()
        {
            subject_count += 1;
        } else {
            auxiliary_product_selections.push(input);
        }
    }
    anyhow::ensure!(
        subject_count == 1,
        "release qualification requires one exact subject selection"
    );
    let overlay_recipe_digest = ryeos_state::objects::canonical_value_digest(&json!({
        "build": signed_build_recipe.as_str(),
        "capture": signed_capture_recipe.as_deref(),
        "recipe_ref": recipe_ref,
    }))?;
    // The gate checks the SOURCE snapshot (the launcher's own head), while the
    // verifier qualifies the overlay snapshot materialized below: the source
    // plus signed recipe Config. That split is sound because the only files
    // the overlay adds or replaces are the signed build recipe and, on a
    // capture lane, the signed capture recipe, both issued by the publisher
    // authority for this release; below, before any verifier is launched, the
    // overlay's resolved recipe must equal the publisher-authorized raw digest
    // and verify as trusted. Every other byte of the overlay is the gated head.
    // The same gate the qualification launch runs: the operator's own head
    // for the name the source snapshot declares, at exactly that snapshot.
    let release_signer_identity =
        super::product_qualification_launch::state_pinned_qualification_logical_project(
            &state,
            &context,
            source_generation.source_snapshot_hash(),
        )
        .map_err(|error| anyhow::anyhow!("release source identity: {error}"))?;
    let release_head_source = super::product_qualification_launch::ReleaseHeadSource {
        head_snapshot_hash: source_generation.source_snapshot_hash().to_owned(),
    };
    let workspace = tokio::task::spawn_blocking(move || {
        source_generation.materialize_with_recipe_overlay(
            &signed_build_recipe,
            build_recipe_filename,
            build_recipe_must_match_source,
            capture_recipe_filename,
            signed_capture_recipe.as_deref(),
        )
    })
    .await
    .context("release qualification overlay materializer stopped")??;
    let mut overlay = crate::routes::response_modes::execute_mode::resolve_project_context_off_thread(
        crate::routes::response_modes::execute_mode::ResolveProjectContextRequest {
            state: state.as_ref().clone(),
            source: ryeos_executor::execution::project_source::ProjectSource::CaptureLiveFullProject,
            project_path: workspace.path().to_path_buf(),
            principal_id: context.fingerprint.clone(),
            checkout_id: format!("bundle-qualification-{}", uuid::Uuid::new_v4()),
            pinned_realization: Some(ryeos_executor::execution::project_source::PinnedContextRealization::ReadOnly),
            normalization: crate::routes::response_modes::execute_mode::ProjectRootNormalization::CanonicalizeLive,
            launch_timings: None, reach: ryeos_executor::execution::snapshot_reach::ReachInput::NotNamed,
        },
    )
    .await
    .map_err(|error| anyhow::anyhow!("capture release qualification overlay: {error}"))?;
    let snapshot_hash = overlay
        .snapshot_hash
        .clone()
        .context("release qualification lost its overlay snapshot")?;
    let site_id = state.threads.site_id().to_owned();
    let plan_ctx = ryeos_engine::contracts::PlanContext {
        // The overlay copies the release source generation into a private
        // workspace; project-scoped signers are matched on the registered
        // project the generation stands for, never on that workspace.
        logical_project: ryeos_engine::contracts::LogicalProject::Stated(release_signer_identity),
        requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: context.fingerprint.clone(),
                scopes: context.scopes.clone(),
            },
        ),
        project_context: ryeos_engine::contracts::ProjectContext::LocalPath {
            path: overlay.effective_path.clone(),
        },
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: snapshot_hash.clone(),
            },
        current_site_id: site_id.clone(),
        origin_site_id: context.execution_origin(&site_id),
        execution_hints: Default::default(),
        scheduled_fire: None,
        validate_only: false,
    };
    let recipe_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(recipe_ref)?;
    let resolved_recipe = overlay.request_engine.resolve(&plan_ctx, &recipe_ref)?;
    ensure_recipe_matches_authorized_digest(
        &recipe_ref,
        &resolved_recipe.raw_content_digest,
        &expected_recipe_raw_digest,
        "protected qualifier overlay differs from publisher-authorized recipe",
    )?;
    overlay
        .request_engine
        .verify(&plan_ctx, resolved_recipe)
        .context("publisher-authorized qualification recipe is not trusted")?;

    let maximum_bytes = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord>()?
        .limits
        .max_total_bytes;
    compose_pinned_release_consumer(
        Arc::clone(&state),
        context.clone(),
        graph_ref.to_owned(),
        snapshot_hash.clone(),
        complete_selections,
        maximum_bytes,
    )
    .await?;

    // Snapshot wrappers carry a capture timestamp, so their hashes change on
    // retry even when the exact overlay bytes do not. Use the authenticated
    // tree and policy identities for the stable stage coordinate. The actual
    // snapshot hash remains sealed by the protected launch purpose.
    let snapshot = ryeos_state::objects::ProjectSnapshot::from_value(
        &state
            .state_store
            .pinned_state_authority()?
            .cas_store()?
            .get_object(&snapshot_hash)?
            .context("release qualification overlay snapshot is absent")?,
    )?;
    // The recorded service root is an executor-owned retry coordinate. When
    // absent, exact stage content still produces one stable launch id.
    let stage = json!({
        "schema": "ryeos.bundle_release_qualification_launch.v1",
        "owner": context.fingerprint,
        "site": site_id,
        "origin_site": context.execution_origin(&site_id),
        "recorded_service_root": context.recorded_service_root_id(),
        "overlay_recipes": overlay_recipe_digest,
        "recipe_ref": recipe_ref.to_string(),
        "recipe_raw_digest": expected_recipe_raw_digest,
        "qualifier_ref": graph_ref,
        "subject_witness": witness_hash,
        "relationship": relationship_name,
        "auxiliary_selections": auxiliary_product_selections,
    });
    let launch_id = release_stage_launch_id(&snapshot, &stage)?;
    // Take the owner's place, and the place of the retention loop it may start
    // after an uncertain handoff, in the state-task tracker before the staged
    // snapshot leaves the overlay: a daemon that is shutting down refuses
    // here, with nothing taken, and neither spawn below can be refused.
    let owner_place = state.state_tasks.reserve().map_err(|_| {
        anyhow::anyhow!("the daemon is shutting down; the release qualification was not started")
    })?;
    let retention_place = state.state_tasks.reserve().map_err(|_| {
        anyhow::anyhow!("the daemon is shutting down; the release qualification was not started")
    })?;
    let captured = overlay
        .take_captured_generation()
        .context("release qualification lost its staged overlay snapshot")?;
    // The outer service request may be cancelled while the protected owner is
    // still admitting its root. Move the staged snapshot into a detached task
    // before awaiting handoff so cancellation cannot release its CAS roots.
    let launch_owner = spawn_protected_qualification_launch_owner(
        owner_place,
        retention_place,
        captured,
        super::product_qualification_launch::Request {
            launch_id: launch_id.clone(),
            witness_hash,
            witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            relationship_name,
            consumer_invocation: None,
            project_context: Some(ryeos_app::external_content::product_qualification::launch::ProductQualificationProjectContext { snapshot_hash, project_path: None }),
            auxiliary_product_selections,
        },
        context,
        Arc::clone(&state),
        graph_ref.to_owned(),
        full_product_selections,
        Some(release_head_source),
        #[cfg(test)]
        None,
    );
    drop(overlay);
    drop(workspace);
    let accepted = launch_owner.await.with_context(|| {
        format!("protected qualification launch {launch_id} owner stopped; query launch/status")
    })??;
    let thread_id = accepted
        .get("thread_id")
        .and_then(Value::as_str)
        .context("protected qualification lost its checked thread identity")?
        .to_owned();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1800);
    loop {
        if let Some(thread) = state.threads.get_thread(&thread_id)?
            && ryeos_state::objects::ThreadStatus::from_str_lossy(&thread.status).is_some_and(
                |status| {
                    status.is_terminal() && status != ryeos_state::objects::ThreadStatus::Continued
                },
            )
        {
            let envelope = json!({"thread":{"thread_id": thread_id}});
            return normalize_retained_dispatch_terminal(envelope, Some(&thread_id), |id| {
                Ok(state
                    .threads
                    .build_execute_result(id)?
                    .map(|terminal| (thread.status.clone(), terminal)))
            });
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "protected release qualification did not reach a terminal within 30 minutes; query launch/status for {launch_id}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

fn spawn_protected_qualification_launch_owner(
    owner_place: ryeos_app::app_state_tasks::AppStateTasksReservation,
    retention_place: ryeos_app::app_state_tasks::AppStateTasksReservation,
    captured: ryeos_executor::execution::CapturedProjectGeneration,
    request: super::product_qualification_launch::Request,
    context: HandlerContext,
    state: Arc<AppState>,
    expected_verifier_ref: String,
    full_product_selections: ryeos_state::external_content::products::composition::ProductSelectionInputs,
    release_source: Option<super::product_qualification_launch::ReleaseHeadSource>,
    #[cfg(test)] before_handoff: Option<tokio::sync::oneshot::Receiver<()>>,
) -> tokio::task::JoinHandle<anyhow::Result<Value>> {
    let task_launch_id = request.launch_id.clone();
    let owner_fingerprint = context.fingerprint.clone();
    owner_place.spawn(async move {
        #[cfg(test)]
        if let Some(before_handoff) = before_handoff {
            let _ = before_handoff.await;
        }
        let launch = super::product_qualification_launch::handle_expected_verifier(
            request,
            context,
            Arc::clone(&state),
            Some(&expected_verifier_ref),
            Some(&full_product_selections),
            release_source,
        )
        .await;
        let accepted = match launch {
            Ok(accepted) => accepted,
            Err(error) => {
                retain_uncertain_release_capture(
                    retention_place,
                    captured,
                    state,
                    task_launch_id.clone(),
                    owner_fingerprint,
                );
                return Err(anyhow::anyhow!(
                    "protected qualification launch {task_launch_id} refused or has uncertain handoff: {error}; query launch/status for this exact owner-bound coordinate"
                ));
            }
        };
        if accepted.get("launch_id").and_then(Value::as_str) != Some(task_launch_id.as_str())
            || accepted.get("thread_id").and_then(Value::as_str).is_none()
        {
            retain_uncertain_release_capture(
                retention_place,
                captured,
                state,
                task_launch_id.clone(),
                owner_fingerprint,
            );
            anyhow::bail!(
                "protected qualification {task_launch_id} returned divergent handoff; query launch/status"
            );
        }
        captured.publish().with_context(|| {
            format!("release qualification {task_launch_id} could not release its staged snapshot; query launch/status")
        })?;
        Ok::<Value, anyhow::Error>(accepted)
    })
}

fn release_stage_launch_id(
    snapshot: &ryeos_state::objects::ProjectSnapshot,
    stage: &Value,
) -> anyhow::Result<String> {
    let digest = ryeos_state::objects::canonical_value_digest(&json!({
        "overlay_tree": snapshot.project_tree_hash,
        "overlay_policy": snapshot.effective_policy_hash,
        "stage": stage,
    }))?;
    Ok(format!("L-{}", &digest[..32]))
}

fn retain_uncertain_release_capture(
    retention_place: ryeos_app::app_state_tasks::AppStateTasksReservation,
    captured: ryeos_executor::execution::CapturedProjectGeneration,
    state: Arc<AppState>,
    launch_id: String,
    owner_fingerprint: String,
) {
    let closing = state.state_tasks.clone();
    retention_place.spawn(async move {
        let wait = async {
            loop {
                match state
                    .state_store
                    .launch_planning_status(&launch_id, &owner_fingerprint)
                {
                    Ok(Some(status)) if status.status != "planning" => break,
                    Ok(None) => break,
                    Ok(Some(_)) | Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                }
            }
        };
        tokio::select! {
            () = wait => {
                if let Err(error) = captured.publish() {
                    tracing::warn!(%error, %launch_id, "release qualification snapshot roots could not be released");
                }
            }
            // Shutdown ends the wait. The capture is dropped unpublished: a
            // dropped capture discards its staged roots exactly as `publish`
            // does, and the next start settles a still-planning launch from
            // its planning row alone, never from these roots.
            () = closing.closed() => {
                tracing::info!(%launch_id, "release qualification capture dropped at shutdown");
            }
        }
    });
}

/// Managed runtimes and direct Tools expose different live response payloads.
/// Only the exact dispatched thread's retained terminal is release authority;
/// never infer success from a runtime payload or recursively search its JSON.
fn normalize_retained_dispatch_terminal(
    mut envelope: Value,
    expected_thread_id: Option<&str>,
    load: impl FnOnce(
        &str,
    ) -> anyhow::Result<
        Option<(String, ryeos_app::thread_lifecycle::ExecuteResponseResult)>,
    >,
) -> anyhow::Result<Value> {
    let thread_id = envelope
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .context("release dispatch omitted its exact thread identity")?;
    if let Some(expected) = expected_thread_id {
        anyhow::ensure!(
            thread_id == expected,
            "release dispatch returned another thread identity"
        );
    }
    let (status, mut terminal) = load(thread_id)?.with_context(|| {
        format!("release execution {thread_id} has no retained terminal result")
    })?;
    let status = ryeos_state::objects::ThreadStatus::from_str_lossy(&status)
        .filter(|status| {
            status.is_terminal() && *status != ryeos_state::objects::ThreadStatus::Continued
        })
        .with_context(|| format!("release execution {thread_id} has no final terminal status"))?;
    // Direct subprocess Tools persist their successful process outcome as
    // `exit:0`; native/managed execution uses `success`. Adapt only this exact
    // retained terminal, and only when lifecycle authority independently says
    // completed with no error. In particular, a soft-failing Tool can also
    // have `exit:0`, but retains Failed status and a non-null error.
    if terminal.outcome_code.as_deref() == Some("exit:0")
        && status == ryeos_state::objects::ThreadStatus::Completed
        && terminal.error.as_ref().is_none_or(Value::is_null)
    {
        terminal.outcome_code = Some("success".to_owned());
    }
    anyhow::ensure!(
        terminal.outcome_code.as_deref() != Some("success")
            || (status == ryeos_state::objects::ThreadStatus::Completed
                && terminal.error.as_ref().is_none_or(Value::is_null)),
        "release execution {thread_id} has contradictory retained success authority"
    );
    envelope["result"] = serde_json::to_value(terminal)?;
    Ok(envelope)
}

pub(crate) fn successful_dispatch_result(envelope: &Value) -> anyhow::Result<&Value> {
    let terminal = envelope
        .get("result")
        .context("release execution omitted its terminal result envelope")?;
    let outcome = terminal.get("outcome_code").and_then(Value::as_str);
    if outcome != Some("success") {
        let thread_id = envelope
            .pointer("/thread/thread_id")
            .and_then(Value::as_str)
            .unwrap_or("unreported");
        let diagnostic = terminal
            .get("error")
            .and_then(|error| error.as_str().or_else(|| error.get("message")?.as_str()))
            .or_else(|| terminal.pointer("/result/error").and_then(Value::as_str))
            .unwrap_or("no terminal diagnostic supplied");
        // Preserve the failing producer's explanation without serializing an
        // unbounded result, arbitrary artifacts, or the whole launch envelope.
        let diagnostic: String = diagnostic.chars().take(4096).collect();
        anyhow::bail!(
            "release execution {thread_id} did not complete successfully ({}): {diagnostic}",
            outcome.unwrap_or("unreported outcome")
        );
    }
    terminal
        .get("result")
        .filter(|value| !value.is_null())
        .context("release execution omitted its successful result")
}

pub(crate) fn accept_dispatch_products(
    envelope: &Value,
    state: &AppState,
) -> anyhow::Result<(
    String,
    ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
)> {
    // Product acceptance must still verify retained terminal authority. Check
    // the release-owned result first so failed producers keep their real error
    // rather than becoming a misleading missing-success-authority error.
    successful_dispatch_result(envelope)?;
    let thread_id = envelope
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .context("release producer omitted its terminal thread identity")?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let capsule = state
        .state_store
        .admitted_launch_capsule(thread_id)?
        .context("release producer has no admitted launch capsule")?;
    let accepted = ryeos_app::external_content::product_build::accept_terminal(
        state, &capsule, thread_id, &guard,
    )?;
    ryeos_app::external_content::product_build::verify_current(
        state,
        &guard,
        &accepted.to_value()?,
        &capsule,
    )?;
    let hash = authority.cas_store()?.store_object(&accepted.to_value()?)?;
    Ok((hash, accepted))
}

pub(crate) async fn publish_qualification(
    state: Arc<AppState>,
    context: HandlerContext,
    witness_hash: String,
    relationship_name: String,
    verifier_chain_root_id: String,
    verifier_thread_id: String,
) -> anyhow::Result<ryeos_app::external_content::product_qualification::ProductQualificationResponse>
{
    let project_context_resolver = super::qualification_project_context::resolver(state.as_ref());
    ryeos_app::external_content::product_qualification::qualify_with_project_context_resolver(
        state,
        context,
        ryeos_app::external_content::product_qualification::ProductQualificationRequest {
            witness_hash,
            witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
            relationship_name,
            verifier_chain_root_id,
            verifier_thread_id,
        },
        Some(project_context_resolver),
    )
    .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_planted_release_execution_recipe_with_another_digest_is_refused_typed() {
        let recipe_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(
            ryeos_bundle::release_execution_recipe_ref!("native-build-products"),
        )
        .unwrap();
        let authorized = lillux::sha256_hex(b"signed per-release recipe");
        let planted = lillux::sha256_hex(b"project-planted recipe at the same ref");
        super::ensure_recipe_matches_authorized_digest(
            &recipe_ref,
            &authorized,
            &authorized,
            "recipe differs",
        )
        .expect("the authorized bytes are admitted");
        let error = super::ensure_recipe_matches_authorized_digest(
            &recipe_ref,
            &planted,
            &authorized,
            "recipe differs",
        )
        .expect_err("a planted recipe is refused");
        match ryeos_app::handler_error::extract_handler_error(&error) {
            Some(ryeos_app::handler_error::HandlerError::Structured { code, status, body }) => {
                assert_eq!(code, super::RELEASE_RECIPE_DIGEST_MISMATCH_CODE);
                assert_eq!(status, 409);
                assert_eq!(
                    body["item_ref"],
                    "config:release-execution/native-build-products"
                );
                assert_eq!(body["resolved_raw_digest"], planted);
                assert_eq!(body["expected_raw_digest"], authorized);
            }
            other => panic!("expected the typed digest refusal, got {other:?}"),
        }
    }

    use super::{
        normalize_retained_dispatch_terminal, release_stage_launch_id,
        selected_release_graph_child, spawn_protected_qualification_launch_owner,
        successful_dispatch_result, verify_recipe_producer_parameters,
    };
    use serde_json::json;

    #[tokio::test]
    async fn cancelled_release_request_retains_snapshot_until_protected_refusal_settles() {
        use base64::Engine as _;
        use ryeos_app::handler_context::HandlerContext;
        use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, WildcardPolicy};
        use ryeos_state::external_content::products::transfer::ProductWitnessSource;
        use std::{sync::Arc, time::Duration};

        let (directory, _state_owner, state) = crate::test_support::build_test_state();
        let state = Arc::new(state);
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        let scopes =
            vec!["ryeos.execute.service.external-content/launch-product-qualification".to_owned()];
        ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
            &state.config.authorized_keys_dir,
            operator.fingerprint(),
            &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "release qualification test operator",
                &scopes,
            ),
            "2026-09-07T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &state.identity,
            WildcardPolicy::Reject,
            false,
            None,
            false,
        )
        .unwrap();
        let context = HandlerContext::new_with_authority(
            operator.principal_id(),
            scopes,
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        );
        let project = directory.path().join("release-overlay");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("qualifier.txt"), b"signed overlay fixture").unwrap();
        let mut overlay = crate::routes::response_modes::execute_mode::resolve_project_context_off_thread(
            crate::routes::response_modes::execute_mode::ResolveProjectContextRequest {
                state: state.as_ref().clone(),
                source: ryeos_executor::execution::project_source::ProjectSource::CaptureLiveFullProject,
                project_path: project,
                principal_id: context.fingerprint.clone(),
                checkout_id: "release-cancel-fixture".to_owned(),
                pinned_realization: Some(ryeos_executor::execution::project_source::PinnedContextRealization::ReadOnly),
                normalization: crate::routes::response_modes::execute_mode::ProjectRootNormalization::CanonicalizeLive,
                launch_timings: None, reach: ryeos_executor::execution::snapshot_reach::ReachInput::NotNamed,
            },
        )
        .await
        .unwrap();
        let snapshot_hash = overlay.snapshot_hash.clone().unwrap();
        let captured = overlay.take_captured_generation().unwrap();
        drop(overlay);
        let staged_contains_snapshot = || {
            state
                .state_store
                .pinned_state_authority()
                .unwrap()
                .require_recovery()
                .unwrap()
                .inspect_staged_cas_root_hashes_read_only()
                .unwrap()
                .object_hashes
                .contains(&snapshot_hash)
        };
        assert!(
            staged_contains_snapshot(),
            "capture must own a staged CAS root"
        );

        let launch_id = format!("L-{}", "c".repeat(32));
        let request = super::super::product_qualification_launch::Request {
            launch_id: launch_id.clone(),
            witness_hash: "d".repeat(64),
            witness_source: ProductWitnessSource::LocalCapture {},
            relationship_name: "missing_qualification_relationship".to_owned(),
            consumer_invocation: None,
            project_context: Some(ryeos_app::external_content::product_qualification::launch::ProductQualificationProjectContext { snapshot_hash: snapshot_hash.clone(), project_path: None }),
            auxiliary_product_selections: Vec::new(),
        };
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let (owner_started_tx, owner_started_rx) = tokio::sync::oneshot::channel();
        let outer_state = Arc::clone(&state);
        let outer_context = context.clone();
        let outer_request = request.clone();
        let outer = tokio::spawn(async move {
            let owner = spawn_protected_qualification_launch_owner(
                outer_state.state_tasks.reserve().unwrap(),
                outer_state.state_tasks.reserve().unwrap(),
                captured,
                outer_request,
                outer_context,
                outer_state,
                "tool:missing/release-verifier".to_owned(),
                Vec::new(),
                None,
                Some(continue_rx),
            );
            owner_started_tx.send(()).unwrap();
            owner.await
        });
        owner_started_rx.await.unwrap();
        outer.abort();
        assert!(outer.await.unwrap_err().is_cancelled());
        assert!(
            staged_contains_snapshot(),
            "outer cancellation released the captured snapshot before owner handoff"
        );
        assert!(
            state
                .state_store
                .launch_planning_status(&launch_id, &context.fingerprint)
                .unwrap()
                .is_none()
        );

        continue_tx.send(()).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let settled = loop {
            if let Some(status) = state
                .state_store
                .launch_planning_status(&launch_id, &context.fingerprint)
                .unwrap()
                && status.status == "failed"
                && !staged_contains_snapshot()
            {
                break status;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "protected refusal did not settle and release the staged snapshot"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert!(settled.thread_id.is_none());
        let replay = super::super::product_qualification_launch::handle_expected_verifier(
            request,
            context.clone(),
            Arc::clone(&state),
            Some("tool:missing/release-verifier"),
            Some(&Vec::new()),
            None,
        )
        .await;
        assert!(replay.is_err(), "replayed launch coordinate must refuse");
        assert_eq!(
            state
                .state_store
                .launch_planning_status(&launch_id, &context.fingerprint)
                .unwrap()
                .unwrap(),
            settled,
            "replay must not reserve another protected verifier"
        );
    }

    #[test]
    fn protected_release_stage_reuses_id_across_timestamped_recapture() {
        let first = ryeos_state::objects::ProjectSnapshot {
            project_tree_hash: "a".repeat(64),
            effective_policy_hash: "b".repeat(64),
            message: None,
            parent_hashes: Vec::new(),
            created_at: "2026-09-29T00:00:00Z".to_owned(),
            source: "explicit-execution-policy-capture".to_owned(),
            restored_from: None,
        };
        let mut recaptured = first.clone();
        recaptured.created_at = "2026-09-29T00:00:01Z".to_owned();
        assert_ne!(
            ryeos_state::objects::canonical_value_digest(&first.to_value()).unwrap(),
            ryeos_state::objects::canonical_value_digest(&recaptured.to_value()).unwrap(),
        );
        let stage = json!({
            "owner": "fp:operator",
            "site": "site-a",
            "recorded_service_root": "T-release",
            "overlay_recipes": "c".repeat(64),
            "recipe_ref": ryeos_bundle::release_execution_recipe_ref!("signed-capture-products"),
            "qualifier_ref": "tool:ryeos/bundle-release/native-qualify",
            "subject_witness": "d".repeat(64),
            "relationship": "signed_native_bundle_to_release_qualification",
            "auxiliary_selections": [{"selection":{"declaration_id":"python","witness_hash":"e".repeat(64),"qualification_hash":"f".repeat(64)}}],
        });
        let id = release_stage_launch_id(&first, &stage).unwrap();
        assert_eq!(id, release_stage_launch_id(&recaptured, &stage).unwrap());
        assert!(ryeos_app::state_store::is_canonical_launch_id(&id));
        let mut changed_tree = first.clone();
        changed_tree.project_tree_hash = "0".repeat(64);
        assert_ne!(id, release_stage_launch_id(&changed_tree, &stage).unwrap());
        let mut changed_policy = first.clone();
        changed_policy.effective_policy_hash = "1".repeat(64);
        assert_ne!(
            id,
            release_stage_launch_id(&changed_policy, &stage).unwrap()
        );
        let mut changed_selector = stage.clone();
        changed_selector["auxiliary_selections"][0]["selection"]["qualification_hash"] =
            json!("2".repeat(64));
        assert_ne!(
            id,
            release_stage_launch_id(&first, &changed_selector).unwrap()
        );
    }

    fn retained_terminal(
        status: &str,
        outcome: &str,
        result: serde_json::Value,
        error: serde_json::Value,
    ) -> (String, ryeos_app::thread_lifecycle::ExecuteResponseResult) {
        (
            status.to_owned(),
            ryeos_app::thread_lifecycle::ExecuteResponseResult {
                outcome_code: Some(outcome.to_owned()),
                result: Some(result),
                error: Some(error),
                artifacts: Vec::new(),
            },
        )
    }

    #[test]
    fn managed_release_dispatch_uses_exact_retained_terminal_not_live_payload() {
        let live = json!({
            "thread":{"thread_id":"T-producer"},
            "result":{"success":true,"status":"completed","result":{"schema":"spoof"}}
        });
        let normalized =
            normalize_retained_dispatch_terminal(live.clone(), Some("T-producer"), |id| {
                assert_eq!(id, "T-producer");
                Ok(Some(retained_terminal(
                    "completed",
                    "success",
                    json!({"schema":"retained"}),
                    json!(null),
                )))
            })
            .unwrap();
        assert_eq!(
            successful_dispatch_result(&normalized).unwrap()["schema"],
            "retained"
        );

        let failed = normalize_retained_dispatch_terminal(live, None, |_| {
            Ok(Some(retained_terminal(
                "failed",
                "failed",
                json!({"outcome_code":"success","result":{"schema":"spoof"}}),
                json!("spawn item: inspect source-backed sandbox mount target ENOENT"),
            )))
        })
        .unwrap();
        let diagnostic = successful_dispatch_result(&failed).unwrap_err().to_string();
        assert!(diagnostic.contains("T-producer"));
        assert!(diagnostic.contains("failed"));
        assert!(diagnostic.contains("inspect source-backed sandbox mount target ENOENT"));
        assert!(!diagnostic.contains("spoof"));
    }

    #[test]
    fn release_dispatch_requires_present_exact_retained_terminal() {
        let live = json!({"thread":{"thread_id":"T-producer"},"result":{"outcome_code":"success","result":{}}});
        assert!(normalize_retained_dispatch_terminal(live.clone(), None, |_| Ok(None)).is_err());
        assert!(
            normalize_retained_dispatch_terminal(live, Some("T-other"), |_| {
                panic!("mismatched dispatch must not read another terminal")
            })
            .is_err()
        );
        assert!(
            normalize_retained_dispatch_terminal(json!({"result":{}}), None, |_| {
                panic!("missing identity must not read terminal")
            })
            .is_err()
        );
    }

    #[test]
    fn retained_nested_failure_diagnostic_is_bounded_not_success_authority() {
        let normalized = normalize_retained_dispatch_terminal(
            json!({"thread":{"thread_id":"T-producer"},"result":{"success":true}}),
            None,
            |_| Ok(Some(retained_terminal("failed", "failed", json!({
                "error":"é".repeat(8192), "outcome_code":"success", "artifacts":["do-not-dump"]
            }), json!(null)))),
        ).unwrap();
        let diagnostic = successful_dispatch_result(&normalized)
            .unwrap_err()
            .to_string();
        assert_eq!(diagnostic.matches('é').count(), 4096);
        assert!(!diagnostic.contains("do-not-dump"));
    }

    #[test]
    fn release_dispatch_rejects_nonterminal_or_contradictory_retained_success() {
        for status in ["running", "continued", "failed", "unknown"] {
            let live = json!({"thread":{"thread_id":"T-producer"},"result":{"success":true}});
            assert!(
                normalize_retained_dispatch_terminal(live, None, |_| {
                    let (_, terminal) =
                        retained_terminal("completed", "success", json!({}), json!(null));
                    Ok(Some((status.to_owned(), terminal)))
                })
                .is_err(),
                "{status}"
            );
        }
    }

    #[test]
    fn direct_tool_exit_zero_is_adapted_only_with_completed_error_free_authority() {
        let live = json!({
            "thread":{"thread_id":"T-producer"},
            "result":{"outcome_code":"exit:99","result":{"schema":"untrusted"}}
        });
        let normalized =
            normalize_retained_dispatch_terminal(live.clone(), Some("T-producer"), |_| {
                Ok(Some(retained_terminal(
                    "completed",
                    "exit:0",
                    json!({"schema":"retained"}),
                    json!(null),
                )))
            })
            .unwrap();
        assert_eq!(
            normalized
                .pointer("/result/outcome_code")
                .and_then(serde_json::Value::as_str),
            Some("success")
        );
        assert_eq!(
            successful_dispatch_result(&normalized).unwrap()["schema"],
            "retained"
        );

        // A process exit code alone does not authorize success: Tools that
        // report a soft failure can exit 0, but retain Failed + an error.
        let soft_failure =
            normalize_retained_dispatch_terminal(live.clone(), Some("T-producer"), |_| {
                Ok(Some(retained_terminal(
                    "failed",
                    "exit:0",
                    json!({"schema":"must-not-be-accepted"}),
                    json!({"soft_failure":true}),
                )))
            })
            .unwrap();
        assert_eq!(
            soft_failure
                .pointer("/result/outcome_code")
                .and_then(serde_json::Value::as_str),
            Some("exit:0")
        );
        assert!(successful_dispatch_result(&soft_failure).is_err());

        // Contradictory Completed+error authority is not normalized either.
        let contradictory =
            normalize_retained_dispatch_terminal(live.clone(), Some("T-producer"), |_| {
                Ok(Some(retained_terminal(
                    "completed",
                    "exit:0",
                    json!({"schema":"must-not-be-accepted"}),
                    json!({"reported_failure":true}),
                )))
            })
            .unwrap();
        assert_eq!(
            contradictory
                .pointer("/result/outcome_code")
                .and_then(serde_json::Value::as_str),
            Some("exit:0")
        );
        assert!(successful_dispatch_result(&contradictory).is_err());

        // A nonzero exit stays a failure even if a corrupted terminal claims
        // Completed; the strict downstream checker never accepts it.
        let nonzero = normalize_retained_dispatch_terminal(live, Some("T-producer"), |_| {
            Ok(Some(retained_terminal(
                "completed",
                "exit:1",
                json!({"schema":"must-not-be-accepted"}),
                json!(null),
            )))
        })
        .unwrap();
        assert_eq!(
            nonzero
                .pointer("/result/outcome_code")
                .and_then(serde_json::Value::as_str),
            Some("exit:1")
        );
        assert!(successful_dispatch_result(&nonzero).is_err());
    }

    #[test]
    fn release_graphs_bind_one_exact_child_tool_selection() {
        let assets = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/bundle-release/.ryeos/graphs/ryeos/bundle-release");
        for name in [
            "portable-build",
            "portable-signed-capture",
            "native-build",
            "signed-capture",
            "core-seed-build",
            "core-seed-capture",
            "substrate-build",
        ] {
            let source = std::fs::read_to_string(assets.join(format!("{name}.yaml"))).unwrap();
            let graph: serde_json::Value = serde_yaml::from_str(&source).unwrap();
            assert_eq!(
                selected_release_graph_child(&graph).unwrap(),
                format!("tool:ryeos/bundle-release/{name}")
            );
        }
        assert!(selected_release_graph_child(&json!({"config":{"nodes":{}}})).is_err());
        assert!(
            selected_release_graph_child(&json!({"config":{"nodes":{"build":{"action":{
                "item_id":"tool:ryeos/bundle-release/portable-build",
                "product_selections":"${inputs.other}"
            }}}}}))
            .is_err()
        );
    }

    #[test]
    fn successful_result_rejects_failed_or_empty_terminal_envelopes() {
        assert!(successful_dispatch_result(&json!({"result":{"outcome_code":"failed"}})).is_err());
        assert!(
            successful_dispatch_result(&json!({"result":{"outcome_code":"success","result":null}}))
                .is_err()
        );
        assert_eq!(
            successful_dispatch_result(
                &json!({"result":{"outcome_code":"success","result":{"schema":"ok"}}})
            )
            .unwrap()["schema"],
            "ok"
        );
    }

    #[test]
    fn failed_release_result_preserves_producer_identity_and_error() {
        for error in [
            json!("realization command requires a child-owned declaration"),
            json!({"message": "realization command requires a child-owned declaration"}),
        ] {
            let envelope = json!({
                "thread": {"thread_id": "T-producer"},
                "result": {"outcome_code": "failed", "error": error, "result": null},
            });
            let message = successful_dispatch_result(&envelope)
                .unwrap_err()
                .to_string();
            assert!(message.contains("T-producer"));
            assert!(message.contains("failed"));
            assert!(message.contains("child-owned declaration"));
        }
    }

    #[test]
    fn failed_release_result_bounds_diagnostics_without_dumping_artifacts() {
        let envelope = json!({
            "result": {
                "outcome_code": "failed",
                "error": "é".repeat(8192),
                "artifacts": ["do-not-dump"],
            },
        });
        let message = successful_dispatch_result(&envelope)
            .unwrap_err()
            .to_string();
        assert_eq!(message.matches('é').count(), 4096);
        assert!(!message.contains("do-not-dump"));
    }

    #[test]
    fn release_recipe_preflight_rejects_unbound_calibration_parameters() {
        let assets = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/bundle-release/.ryeos/config/bundle-release");
        for (filename, producer) in [
            ("calibration-portable-build-products.yaml", "portable-build"),
            (
                "calibration-portable-capture-products.yaml",
                "portable-signed-capture",
            ),
            ("calibration-core-build-products.yaml", "core-seed-build"),
            (
                "calibration-core-capture-products.yaml",
                "core-seed-capture",
            ),
            (
                "calibration-substrate-build-products.yaml",
                "substrate-build",
            ),
        ] {
            let source = std::fs::read_to_string(assets.join(filename)).unwrap();
            let producer = format!("graph:ryeos/bundle-release/{producer}");
            let mut recipe: serde_json::Value = serde_yaml::from_str(&source).unwrap();
            // Exercise an exact request without requiring a production or a
            // signer: these fixtures are shape tests, not admitted evidence.
            let parameters = json!({"exact_request": "run-1"});
            for relationship in recipe["product_relationships"]["relationships"]
                .as_array_mut()
                .unwrap()
            {
                relationship["producer"]["parameters"] = parameters.clone();
            }
            let exact = serde_json::to_string(&recipe).unwrap();
            assert!(verify_recipe_producer_parameters(&exact, &producer, &parameters).unwrap());
            assert!(verify_recipe_producer_parameters(&exact, &producer, &json!({})).is_err());
            assert!(
                verify_recipe_producer_parameters(
                    &exact,
                    &producer,
                    &json!({"exact_request": "run-2"})
                )
                .is_err()
            );
            // A verifier using this recipe is not its producer. It has its
            // own independently checked parameters and qualification policy.
            assert!(
                !verify_recipe_producer_parameters(
                    &exact,
                    "tool:ryeos/bundle-release/portable-qualify",
                    &json!({}),
                )
                .unwrap()
            );
        }
    }
}
