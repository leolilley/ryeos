//! Operator-owned external-content import, binding, and integrity operations.
//!
//! The API layer authenticates ordinary signed service execution; this module
//! keeps ambient import and general binding local-operator-only. Exact owned
//! product operations also admit configured remote operators. Both resolve the
//! node-owned import policy and reuse the same meaning-blind state primitives;
//! no product selector grants another owner's bytes or ambient filesystem access.

use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_state::external_content::products::transfer::ProductWitnessSource;
use serde::{Deserialize, Serialize};

use crate::handler_context::HandlerContext;
use crate::state::AppState;
use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;

/// The key a call on node-wide external content acts as. Such a call reaches
/// every owner's content, so the gate must have admitted every capability
/// the service required at scope any. A browser seat never does: the
/// capability names it was minted with carry no owner scope. The answer is
/// the calling key's bare fingerprint, the form upload stages are owned by.
pub fn require_every_owner(context: &HandlerContext) -> anyhow::Result<String> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    if !context.reaches_every_owner() {
        return Err(crate::handler_error::typed_refusal(
            "scope_any_required",
            403,
            "this action needs the service's capability at scope any",
        )
        .into());
    }
    crate::operator_authority::canonical_key_fingerprint(&context.fingerprint)
}

/// The key a call acts as, verified: the bare fingerprint a stage or a
/// binding records. Whether the call may act on a given record was judged at
/// the gate.
pub fn acting_key(context: &HandlerContext) -> anyhow::Result<String> {
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    crate::operator_authority::canonical_key_fingerprint(&context.fingerprint)
}

/// The service capability a binding is written under, recorded in the binding
/// so its authorizer can be judged against it at every later use.
pub mod binding_capability {
    pub const INSTALLED: &str = "ryeos.execute.service.external-content/bind-installed";
    pub const PROJECT_PRODUCT: &str = "ryeos.execute.service.external-content/bind-project-product";
    pub const SELECTED: &str = "ryeos.execute.service.external-content/bind-selected";
    pub const COMPOSE: &str = "ryeos.execute.service.external-content/compose-product";
    pub const RELEASE: &str = "ryeos.execute.service.external-content/release";
    pub const REBIND: &str = "ryeos.execute.service.external-content/rebind";
    pub const ACTIVATE: &str = "ryeos.execute.service.external-content/activate";
}

pub mod candidate_program;
pub mod consumer_qualification_context;
pub mod content_qualification;
pub mod product_build;
pub mod product_composition;
pub mod product_program;
pub mod product_qualification;
pub mod product_receipt;
pub mod products;
pub mod qualification_launch;
pub mod qualification_owner;
pub mod qualification_testimony;
pub mod rebind;
pub mod remote_testimony_inspection;
mod retained_binding;
mod retained_product;
mod retained_result;
pub mod stranded;

const BINDING_HEAD_NAMESPACE: &str = ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportShape {
    File,
    Tree,
}

/// The two mechanically distinct retained-storage implementations. The
/// resulting manifest remains self-describing; this selection controls only
/// how the operator capture writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportStorage {
    Content,
    LargeContent,
}

/// Whether an imported large file is copied into the store or held where
/// the root keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportHold {
    /// Hold the file by reference, in place. The root must be declared in
    /// place by node policy and proven at an accepted grade.
    InPlace,
    /// Copy the bytes into the store, whatever the root declares.
    Owned,
}

impl ImportHold {
    fn label(self) -> &'static str {
        match self {
            Self::InPlace => "in_place",
            Self::Owned => "owned",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemImportRequest {
    pub root: String,
    pub path: String,
    pub shape: ImportShape,
    pub storage: ImportStorage,
    pub maximum_bytes: u64,
    #[serde(default)]
    pub expected_file_sha256: Option<String>,
    /// Absent, the root's own declaration decides: a root declared in place
    /// holds by reference, any other copies.
    #[serde(default)]
    pub hold: Option<ImportHold>,
}

/// Source selection is explicit and closed. Neither a snapshot hash nor a
/// named root can be substituted for the other source's authorization.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImportRequest {
    Filesystem(FilesystemImportRequest),
    RetainedResult(RetainedResultImportRequest),
    RetainedBinding(RetainedBindingImportRequest),
    RetainedProduct(RetainedProductImportRequest),
}

/// Fresh import capability for bytes retained by one exact published product
/// witness. Publication grants no consumer access; ordinary bind still decides.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedProductImportRequest {
    pub witness_hash: String,
    pub witness_source: ProductWitnessSource,
    pub maximum_bytes: u64,
}

/// Reuse the complete exact manifest of a currently active binding.
/// The binding owns shape/storage/manifest identity; callers cannot restate
/// them or use an old import receipt to authorize another consumer. A local
/// operator must explicitly name an admitted non-local binding owner.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedBindingImportRequest {
    pub binding_hash: String,
    pub maximum_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedResultImportRequest {
    pub chain_root_id: String,
    pub thread_id: String,
    pub result_project_snapshot_hash: String,
    pub path: String,
    pub shape: ImportShape,
    pub storage: ImportStorage,
    pub maximum_bytes: u64,
    #[serde(default)]
    pub expected_file_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImportResponse {
    pub staging_id: String,
    pub request_digest: String,
    pub manifest_hash: String,
    pub manifest_kind: String,
    pub entry_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindRequest {
    pub staging_id: String,
    pub request_digest: String,
    pub manifest_hash: String,
    /// The consumer item. Absent for a project-product binding, which names a
    /// project, not an item.
    #[serde(default)]
    pub consumer_ref: Option<String>,
    pub consumer_kind: BindConsumerKind,
    /// The owner+name project identity (`pid:v1:<owner>/<name>`) of a
    /// project-product binding.
    #[serde(default)]
    pub project_identity: Option<String>,
    #[serde(default)]
    pub project_snapshot_hash: Option<String>,
    /// Logical project coordinate retained by the shared snapshot context.
    /// Resolution reads only the materialized snapshot; this path is neither
    /// opened nor committed to binding identity.
    #[serde(default)]
    pub project_path: Option<std::path::PathBuf>,
    /// Complete root product-selection batch used to reconstruct an exact D1
    /// consumer before binding this independently staged literal manifest.
    /// Absence retains the ordinary unselected literal-binding path.
    #[serde(default)]
    pub product_selections:
        Option<Vec<ryeos_state::external_content::products::composition::ProductSelection>>,
    /// Exact currently admitted operator that owns every selected product.
    /// The configured local operator still authorizes and publishes the bind.
    #[serde(default)]
    pub product_owner_principal: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindConsumerKind {
    InstalledBundle,
    PinnedProject,
    ProjectProduct,
}

impl BindRequest {
    pub fn validate_consumer_request(&self) -> anyhow::Result<()> {
        validate_consumer_ref_presence(self.consumer_kind, self.consumer_ref.as_deref())?;
        validate_consumer_fields(
            self.consumer_kind,
            self.project_identity.as_deref(),
            self.project_snapshot_hash.as_deref(),
            self.project_path.as_deref(),
            self.product_selections.as_deref(),
            self.product_owner_principal.as_deref(),
        )
    }
}

/// An installed-bundle or selected pinned-project coordinate names its
/// consumer item; a project-product coordinate names a project instead.
pub(crate) fn validate_consumer_ref_presence(
    consumer_kind: BindConsumerKind,
    consumer_ref: Option<&str>,
) -> anyhow::Result<()> {
    match (consumer_kind, consumer_ref) {
        (BindConsumerKind::ProjectProduct, None) => Ok(()),
        (BindConsumerKind::ProjectProduct, Some(_)) => {
            anyhow::bail!("project-product binding names a project, not a consumer_ref")
        }
        (BindConsumerKind::InstalledBundle | BindConsumerKind::PinnedProject, Some(_)) => Ok(()),
        (BindConsumerKind::InstalledBundle | BindConsumerKind::PinnedProject, None) => {
            anyhow::bail!("external-content binding requires a consumer_ref")
        }
    }
}

/// The consumer coordinate shared by bind, the binding inventory and rebind:
/// an installed bundle names no generation; a pinned project names exactly
/// one snapshot, its logical project path and the product selections that
/// keep it generation-scoped; a project product names only its project
/// identity; a product selection always names its exact owner.
pub(crate) fn validate_consumer_fields(
    consumer_kind: BindConsumerKind,
    project_identity: Option<&str>,
    project_snapshot_hash: Option<&str>,
    project_path: Option<&std::path::Path>,
    product_selections: Option<
        &[ryeos_state::external_content::products::composition::ProductSelection],
    >,
    product_owner_principal: Option<&str>,
) -> anyhow::Result<()> {
    match (product_selections, product_owner_principal) {
        (Some(selections), Some(owner)) => {
            product_composition::validate_selection_batch(selections)?;
            let fingerprint = owner.strip_prefix("fp:").ok_or_else(|| {
                anyhow::anyhow!("selected binding product_owner_principal is not canonical")
            })?;
            if let Err(error) = lillux::crypto::Fingerprint::parse(fingerprint) {
                anyhow::bail!("selected binding product_owner_principal is not canonical: {error}");
            }
        }
        (Some(_), None) => {
            anyhow::bail!("selected binding requires an exact product_owner_principal")
        }
        (None, Some(_)) => {
            anyhow::bail!("unselected binding cannot carry product_owner_principal")
        }
        (None, None) => {}
    }
    if consumer_kind != BindConsumerKind::ProjectProduct && project_identity.is_some() {
        anyhow::bail!("only a project-product binding carries project_identity");
    }
    match consumer_kind {
        BindConsumerKind::InstalledBundle
            if project_snapshot_hash.is_none() && project_path.is_none() =>
        {
            Ok(())
        }
        BindConsumerKind::ProjectProduct => {
            if project_snapshot_hash.is_some()
                || project_path.is_some()
                || product_selections.is_some()
            {
                anyhow::bail!(
                    "project-product binding carries no snapshot, project path or product selection"
                );
            }
            let project_identity = project_identity.ok_or_else(|| {
                anyhow::anyhow!("project-product binding requires project_identity")
            })?;
            project_identity
                .parse::<ryeos_state::project_identity::ProjectIdentity>()
                .context("project-product binding project_identity")?;
            Ok(())
        }
        BindConsumerKind::PinnedProject if product_selections.is_none() => {
            anyhow::bail!(
                "pinned-project binding is only for a consumer with product selections; bind an unselected project consumer with consumer_kind project_product"
            )
        }
        BindConsumerKind::PinnedProject
            if project_snapshot_hash.is_some() && project_path.is_some() =>
        {
            let snapshot = project_snapshot_hash.expect("checked pinned-project snapshot");
            if !lillux::valid_hash(snapshot)
                || snapshot.bytes().any(|byte| byte.is_ascii_uppercase())
            {
                anyhow::bail!(
                    "pinned-project binding project_snapshot_hash is not a canonical digest"
                );
            }
            Ok(())
        }
        BindConsumerKind::InstalledBundle => {
            anyhow::bail!("installed-bundle binding cannot carry project snapshot or path fields")
        }
        BindConsumerKind::PinnedProject => {
            anyhow::bail!("pinned-project binding requires project_snapshot_hash and project_path")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BindResponse {
    pub binding_subject_id: String,
    pub binding_id: String,
    pub binding_hash: String,
    pub manifest_hash: String,
    /// Absent for a project-product binding.
    pub consumer_ref: Option<String>,
    /// Absent for a project-product binding.
    pub publisher_fingerprint: Option<String>,
    /// Present only for a project-product binding.
    pub project_identity: Option<String>,
    pub idempotent: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRequest {
    pub binding_subject_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseResponse {
    pub binding_subject_id: String,
    pub binding_id: String,
    pub binding_hash: String,
    pub manifest_hash: String,
    /// Absent for a project-product binding.
    pub consumer_ref: Option<String>,
    /// Absent for a project-product binding.
    pub publisher_fingerprint: Option<String>,
    /// Present only for a project-product binding.
    pub project_identity: Option<String>,
    pub idempotent: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BindingIntegrityFinding {
    pub binding_subject_id: String,
    pub binding_hash: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubResponse {
    pub objects_verified: usize,
    pub bytes_verified: u64,
    pub object_findings: Vec<ryeos_state::LargeObjectIntegrityFinding>,
    /// Byte-damaged objects this scrub moved into quarantine. Each active
    /// binding that needs one now appears in `binding_findings` as refused
    /// for quarantine until its bytes are re-imported.
    pub objects_quarantined: Vec<String>,
    pub bindings_verified: usize,
    pub binding_findings: Vec<BindingIntegrityFinding>,
    pub abandoned_staging_removed: usize,
}

/// The key that owns an upload stage, as `fp:`+hex, or `None` when no stage
/// has the id. The service gate judges a call that names the stage against the
/// identity this key acts for.
pub fn upload_stage_key(state: &AppState, staging_id: &str) -> anyhow::Result<Option<String>> {
    let authority = state.state_store.pinned_state_authority()?;
    let recovery = authority.require_recovery()?;
    Ok(recovery
        .durable_cas_upload_owner(staging_id)?
        .map(|owner| format!("fp:{owner}")))
}

/// The key a published product witness names as its owner, as `fp:`+hex, or
/// `None` when the hash names no product witness. The service gate judges a
/// call that names the witness against the identity this key acts for.
pub fn product_witness_key(state: &AppState, witness_hash: &str) -> anyhow::Result<Option<String>> {
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()?
        .closure_limits()?;
    retained_product::witness_owner(state, &authority, &guard, limits, witness_hash)
}

/// The identity a key acts for, as its `pid:v1:` string, or `None` when the
/// key no longer acts (retired or revoked). Any other failure to resolve the
/// owner refuses the call, as the gate's own lookup does, so a trust-store
/// fault is never recorded as a key that acts for no identity.
fn identity_of_key(state: &AppState, bare_key: &str) -> anyhow::Result<Option<String>> {
    use ryeos_engine::trust::OwnerRefusal;
    match state
        .engine
        .trust_store
        .owner_for(&format!("fp:{bare_key}"))
    {
        Ok(owner) => Ok(Some(owner.principal.to_string())),
        Err(OwnerRefusal::KeyNotActive { .. }) => Ok(None),
        Err(refusal) => anyhow::bail!("the owner of key {bare_key} cannot be resolved: {refusal}"),
    }
}

/// The key that authorized a retained binding, as `fp:`+hex, or `None` when
/// the hash names no binding. The service gate judges a call that names the
/// binding against the identity this key acts for.
pub fn retained_binding_key(
    state: &AppState,
    binding_hash: &str,
) -> anyhow::Result<Option<String>> {
    if !lillux::valid_hash(binding_hash) {
        return Ok(None);
    }
    let closure_policy = state.node_policy.require::<NodeObjectClosurePolicy>()?;
    let authority = state.state_store.pinned_state_authority()?;
    let cas = authority.cas_store()?;
    let Some(value) = cas.get_object(binding_hash)? else {
        return Ok(None);
    };
    let _ = closure_policy;
    match ryeos_state::objects::ExternalContentBinding::from_value(&value) {
        Ok(binding) => Ok(Some(format!("fp:{}", binding.authorized_by))),
        Err(_) => Ok(None),
    }
}

/// Import a file or tree from a node-admitted root on the node's own disk.
pub async fn import_from_root(
    state: Arc<AppState>,
    context: HandlerContext,
    request: FilesystemImportRequest,
) -> anyhow::Result<ImportResponse> {
    import(state, context, ImportRequest::Filesystem(request)).await
}

/// Stage the exact output of a retained result.
pub async fn import_result(
    state: Arc<AppState>,
    context: HandlerContext,
    request: RetainedResultImportRequest,
) -> anyhow::Result<ImportResponse> {
    import(state, context, ImportRequest::RetainedResult(request)).await
}

/// Stage the manifest of an exact active binding.
pub async fn import_binding(
    state: Arc<AppState>,
    context: HandlerContext,
    request: RetainedBindingImportRequest,
) -> anyhow::Result<ImportResponse> {
    import(state, context, ImportRequest::RetainedBinding(request)).await
}

/// Stage the bytes of an exact published product witness.
pub async fn import_product(
    state: Arc<AppState>,
    context: HandlerContext,
    request: RetainedProductImportRequest,
) -> anyhow::Result<ImportResponse> {
    import(state, context, ImportRequest::RetainedProduct(request)).await
}

pub async fn import(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ImportRequest,
) -> anyhow::Result<ImportResponse> {
    match request {
        ImportRequest::Filesystem(request) => import_filesystem(state, context, request).await,
        ImportRequest::RetainedResult(request) => retained_result::import(state, context, request),
        ImportRequest::RetainedBinding(request) => {
            tokio::task::spawn_blocking(move || retained_binding::import(state, context, request))
                .await
                .context("retained binding import worker stopped")?
        }
        ImportRequest::RetainedProduct(request) => {
            tokio::task::spawn_blocking(move || retained_product::import(state, context, request))
                .await
                .context("retained product import worker stopped")?
        }
    }
}

async fn import_filesystem(
    state: Arc<AppState>,
    context: HandlerContext,
    request: FilesystemImportRequest,
) -> anyhow::Result<ImportResponse> {
    // A host path the node's owner admitted in policy is node data: the
    // service gate judged the capability at scope any, and the stage is owned
    // by the key the call signed with.
    context
        .require_verified()
        .map_err(|error| anyhow::anyhow!(error))?;
    let acting = crate::operator_authority::canonical_key_fingerprint(&context.fingerprint)?;
    validate_relative_path(&request.path)?;
    if request.maximum_bytes == 0 {
        bail!("external-content import maximum_bytes must be positive");
    }
    if request.shape != ImportShape::File && request.expected_file_sha256.is_some() {
        bail!("expected_file_sha256 is valid only for a file import");
    }
    if let Some(hash) = request.expected_file_sha256.as_deref()
        && !lillux::valid_hash(hash)
    {
        bail!("expected_file_sha256 is not a canonical sha256 digest");
    }
    let policy = state.node_policy.require::<
        ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord,
    >()?;
    let root_policy = policy
        .roots
        .get(&request.root)
        .ok_or_else(|| anyhow::anyhow!("external-content import root is not admitted"))?;
    if request.maximum_bytes > policy.limits.max_total_bytes {
        bail!("external-content import maximum_bytes exceeds node policy");
    }
    let source_root = lillux::PinnedDirectory::open(&root_policy.path)?
        .ok_or_else(|| anyhow::anyhow!("external-content import root is unavailable"))?;
    let root_identity = source_root.identity()?;
    if root_policy.root_identity != root_identity {
        bail!("external-content import root filesystem identity changed");
    }
    let hold = resolve_import_hold(&request, root_policy)?;
    if let ResolvedHold::InPlace { accept } = &hold {
        require_in_place_proof(&request, &root_policy.path, accept)?;
    }
    let request_digest = import_request_digest(
        &request,
        hold.label(),
        &policy.limits,
        &root_identity,
        state.ignore_matcher.as_ref(),
    )?;
    let publication_key =
        ryeos_state::DurableCasPublicationKey::external_content_import(&request_digest)?;

    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let large_store = authority.large_object_store()?;
    let maximum_entries = if request.shape == ImportShape::File {
        1
    } else {
        policy.limits.max_entries
    };
    // A file held in place writes no bytes to the state filesystem: it needs
    // room for the manifest, a sidecar and a record, and counts nothing
    // against the large-store budget.
    let in_place = matches!(hold, ResolvedHold::InPlace { .. });
    if in_place {
        large_store.require_reference_root(&request.root, &root_identity)?;
    }
    require_import_store_capacity(
        "external-content CAS",
        cas.filesystem_capacity()?,
        policy.limits.minimum_free_bytes,
        if in_place { 0 } else { request.maximum_bytes },
        maximum_entries,
    )?;
    if request.storage == ImportStorage::LargeContent && !in_place {
        require_import_store_capacity(
            "external-content large store",
            large_store.filesystem_capacity()?,
            policy.limits.minimum_free_bytes,
            request.maximum_bytes,
            maximum_entries,
        )?;
    }
    if request.storage == ImportStorage::LargeContent && !in_place {
        let maximum_store_after = large_store
            .total_stored_bytes()?
            .checked_add(request.maximum_bytes)
            .ok_or_else(|| anyhow::anyhow!("external-content store budget overflow"))?;
        if maximum_store_after > policy.limits.store_budget_bytes {
            bail!("external-content import would exceed the node large-store budget");
        }
    }

    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire external-content write permit: {error:#}")
        })?;
    let mut stage = authority
        .require_recovery()?
        .begin_durable_cas_upload_admitted(
            &guard,
            &acting,
            "external-content-import",
            &publication_key,
            None,
        )?;
    let response = match request.storage {
        ImportStorage::Content => capture_content_import(
            &request,
            &policy.limits,
            &policy.content_tier,
            &source_root,
            state.ignore_matcher.as_ref(),
            &guard,
            &cas,
            &mut stage,
            request_digest,
        )?,
        ImportStorage::LargeContent => capture_large_import(
            &request,
            &policy.limits,
            &policy.content_tier,
            &source_root,
            state.ignore_matcher.as_ref(),
            &guard,
            &cas,
            &large_store,
            &mut stage,
            request_digest,
            in_place.then_some(root_identity),
        )?,
    };
    source_root.ensure_path_binding()?;
    drop(stage);
    drop(_permit);
    drop(guard);
    Ok(response)
}

/// How one filesystem import holds its bytes, decided from the request and
/// the root's declaration in signed node policy.
enum ResolvedHold {
    Owned,
    InPlace { accept: Vec<String> },
}

impl ResolvedHold {
    fn label(&self) -> &'static str {
        match self {
            Self::Owned => ImportHold::Owned.label(),
            Self::InPlace { .. } => ImportHold::InPlace.label(),
        }
    }
}

fn resolve_import_hold(
    request: &FilesystemImportRequest,
    root_policy: &ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportRoot,
) -> anyhow::Result<ResolvedHold> {
    let wanted = request.hold.unwrap_or(if root_policy.in_place.is_some() {
        ImportHold::InPlace
    } else {
        ImportHold::Owned
    });
    match (wanted, root_policy.in_place.as_ref()) {
        (ImportHold::Owned, _) => Ok(ResolvedHold::Owned),
        (ImportHold::InPlace, None) => bail!(
            "external-content import root `{}` is not declared for use in place by node policy",
            request.root
        ),
        (ImportHold::InPlace, Some(policy)) => {
            if request.shape != ImportShape::File {
                bail!(
                    "a tree cannot be held in place: only whole files are served by reference, so \
                     a tree import from root `{}` is refused; import it with hold `owned`",
                    request.root
                );
            }
            if request.storage != ImportStorage::LargeContent {
                bail!("only large-content storage can hold a file in place");
            }
            Ok(ResolvedHold::InPlace {
                accept: policy.accept.clone(),
            })
        }
    }
}

/// Re-measure the root now and require the proof to meet the grades the
/// root's declaration accepts. Nothing is copied on trust of an earlier
/// measurement.
fn require_in_place_proof(
    request: &FilesystemImportRequest,
    root_path: &Path,
    accept: &[String],
) -> anyhow::Result<()> {
    let facts = lillux::process_control::ImmutableRootFacts::observe(root_path);
    let evidence = lillux::process_control::decide_immutable_root(&facts).map_err(|reason| {
        anyhow::anyhow!(
            "root `{}` is not proven immutable, so it cannot hold files in place: {reason}",
            request.root
        )
    })?;
    lillux::process_control::admit_immutable_root_proof(accept, &evidence).map_err(|reason| {
        anyhow::anyhow!(
            "root `{}` is proven immutable only at a grade its declaration does not accept: \
             {reason}",
            request.root
        )
    })
}

/// Import one already-verified managed-activation component from a node-owned
/// descriptor-pinned staging directory. The caller must have resolved the
/// signed activation config and authenticated the configured operator; this
/// helper accepts no ambient root name, host path, or caller-selected limit.
pub fn import_managed_activation_component(
    state: &AppState,
    operator_fingerprint: &str,
    activation: &crate::managed_external_content::ResolvedManagedExternalContentActivation,
    component: &crate::managed_external_content::ResolvedManagedActivationComponent,
    source_root: &lillux::PinnedDirectory,
    staged_name: &str,
) -> anyhow::Result<ImportResponse> {
    use crate::managed_external_content::ManagedComponentStorage;

    let admitted_component = activation.component(&component.recipe.id)?;
    if lillux::crypto::Fingerprint::parse(operator_fingerprint).is_err()
        || admitted_component.recipe != component.recipe
        || admitted_component.expected_manifest_hash != component.expected_manifest_hash
        || admitted_component.capture_bounds != component.capture_bounds
    {
        bail!("managed external-content import authority is inconsistent");
    }
    let maximum_bytes = component.capture_bounds.maximum_total_bytes;
    let maximum_file_bytes = component.capture_bounds.maximum_file_bytes;
    let maximum_depth = component.capture_bounds.maximum_depth;
    let maximum_entries = component.capture_bounds.maximum_entries;
    let expected_file_sha256 = component.expected_file_sha256.clone();
    validate_relative_path(staged_name)?;
    let import_policy = state.node_policy.require::<
        ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportPolicyRecord,
    >()?;
    let policy = import_policy.managed_activation.require_enabled()?;
    activation.document.validate_portable()?;
    let request = FilesystemImportRequest {
        root: "managed-activation-staging".to_owned(),
        path: staged_name.to_owned(),
        shape: match component.declaration_kind {
            ryeos_engine::external_content::ExternalContentKind::File => ImportShape::File,
            ryeos_engine::external_content::ExternalContentKind::Tree => ImportShape::Tree,
        },
        storage: match component.recipe.storage {
            ManagedComponentStorage::Content => ImportStorage::Content,
            ManagedComponentStorage::LargeContent => ImportStorage::LargeContent,
        },
        maximum_bytes,
        expected_file_sha256,
        hold: Some(ImportHold::Owned),
    };
    if maximum_depth > import_policy.limits.max_depth
        || maximum_entries > import_policy.limits.max_entries
        || maximum_file_bytes > import_policy.limits.max_file_bytes
        || maximum_bytes > import_policy.limits.max_total_bytes
    {
        bail!("managed external-content component exceeds current node import policy");
    }
    let limits =
        ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits {
            max_depth: maximum_depth,
            max_entries: maximum_entries,
            max_file_bytes: maximum_file_bytes,
            max_total_bytes: maximum_bytes,
            store_budget_bytes: policy
                .store_budget_bytes
                .min(import_policy.limits.store_budget_bytes),
            minimum_free_bytes: policy
                .minimum_free_bytes
                .max(import_policy.limits.minimum_free_bytes),
        };
    let policy_digest = crate::managed_external_content_operation::managed_policy_digest(
        &import_policy.limits,
        policy,
    )?;
    let request_digest = ryeos_state::objects::canonical_value_digest(&serde_json::json!({
        "schema":"ryeos.managed_external_content_import.v3",
        "activation_program_digest":activation.activation_program_digest,
        "consumer_ref":activation.document.consumer_ref,
        "component":component.recipe,
        "derived_consumer_authority":{
            "kind":component.declaration_kind,
            "manifest_hash":component.expected_manifest_hash,
            "manifest_kind":component.expected_manifest_kind,
        },
        "policy_digest":policy_digest,
        "capture_floor_rules":ryeos_state::project_sync::durable_content_capture_floor_rules(),
        "configured_ignore_patterns":state.ignore_matcher.canonical_patterns(),
    }))?;
    let publication_key =
        ryeos_state::DurableCasPublicationKey::external_content_import(&request_digest)?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let large_store = authority.large_object_store()?;
    require_import_store_capacity(
        "managed external-content CAS",
        cas.filesystem_capacity()?,
        limits.minimum_free_bytes,
        maximum_bytes,
        maximum_entries,
    )?;
    if request.storage == ImportStorage::LargeContent {
        require_import_store_capacity(
            "managed external-content large store",
            large_store.filesystem_capacity()?,
            limits.minimum_free_bytes,
            maximum_bytes,
            maximum_entries,
        )?;
    }
    if request.storage == ImportStorage::LargeContent
        && large_store
            .total_stored_bytes()?
            .checked_add(maximum_bytes)
            .ok_or_else(|| anyhow::anyhow!("managed external-content store budget overflow"))?
            > limits.store_budget_bytes
    {
        bail!("managed external-content import would exceed the node large-store budget");
    }

    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire managed external-content write permit: {error:#}")
        })?;
    let mut stage = authority
        .require_recovery()?
        .begin_durable_cas_upload_admitted(
            &guard,
            operator_fingerprint,
            "managed-external-content-import",
            &publication_key,
            None,
        )?;
    let response = match request.storage {
        ImportStorage::Content => capture_content_import(
            &request,
            &limits,
            &import_policy.content_tier,
            source_root,
            state.ignore_matcher.as_ref(),
            &guard,
            &cas,
            &mut stage,
            request_digest,
        )?,
        ImportStorage::LargeContent => capture_large_import(
            &request,
            &limits,
            &import_policy.content_tier,
            source_root,
            state.ignore_matcher.as_ref(),
            &guard,
            &cas,
            &large_store,
            &mut stage,
            request_digest,
            None,
        )?,
    };
    if response.manifest_hash != component.expected_manifest_hash
        || response.manifest_kind != component.expected_manifest_kind
    {
        let entries =
            ryeos_state::objects::load_if_large_content_manifest(&cas, &response.manifest_hash)
                .ok()
                .flatten()
                .map(|manifest| {
                    manifest
                        .entries
                        .iter()
                        .map(|entry| {
                            format!(
                                "{}|{:?}|{:?}|{:?}|{}|{:?}",
                                entry.path,
                                entry.kind,
                                entry.mode,
                                entry.size,
                                entry
                                    .file_sha256
                                    .as_deref()
                                    .or(entry.blob_hash.as_deref())
                                    .unwrap_or("-"),
                                entry.target
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_else(|| "imported manifest unreadable".to_owned());
        bail!(
            "managed external-content component differs from its signed manifest commitment: expected {} {}, imported {} {} entries [{}]",
            component.expected_manifest_kind,
            component.expected_manifest_hash,
            response.manifest_kind,
            response.manifest_hash,
            entries
        );
    }
    source_root.ensure_path_binding()?;
    drop(stage);
    drop(_permit);
    drop(guard);
    Ok(response)
}

// A captured entry can transiently require a staged file plus its immutable
// object, sidecar, lock, and hash-shard directories. Reserve conservatively on
// each actual destination filesystem; deduplication only improves the margin.
const IMPORT_ALLOCATION_UNITS_PER_ENTRY: u64 = 8;
const IMPORT_FIXED_ALLOCATION_UNITS: u64 = 64;

fn require_import_store_capacity(
    label: &str,
    capacity: lillux::FilesystemCapacity,
    minimum_free_bytes: u64,
    maximum_bytes: u64,
    maximum_entries: usize,
) -> anyhow::Result<()> {
    let maximum_entries = u64::try_from(maximum_entries)?;
    let file_identities = maximum_entries
        .checked_mul(IMPORT_ALLOCATION_UNITS_PER_ENTRY)
        .and_then(|value| value.checked_add(IMPORT_FIXED_ALLOCATION_UNITS))
        .ok_or_else(|| anyhow::anyhow!("{label} file-identity reserve overflow"))?;
    let allocation_overhead = file_identities
        .checked_mul(capacity.allocation_unit_bytes)
        .ok_or_else(|| anyhow::anyhow!("{label} allocation reserve overflow"))?;
    let required_free = minimum_free_bytes
        .checked_add(maximum_bytes)
        .and_then(|value| value.checked_add(allocation_overhead))
        .ok_or_else(|| anyhow::anyhow!("{label} free-space requirement overflow"))?;
    if capacity.available_bytes < required_free {
        bail!(
            "{label} requires {required_free} available bytes, observed {}",
            capacity.available_bytes
        );
    }
    if capacity.available_files < file_identities {
        bail!(
            "{label} requires {file_identities} available file identities, observed {}",
            capacity.available_files
        );
    }
    Ok(())
}

pub async fn bind(
    state: Arc<AppState>,
    context: HandlerContext,
    request: BindRequest,
) -> anyhow::Result<BindResponse> {
    let acting = acting_key(&context)?;
    ensure_unselected_bind_request(&request, BindConsumerKind::InstalledBundle)?;
    let consumer = resolve_installed_external_content_consumer(
        &state,
        request
            .consumer_ref
            .as_deref()
            .expect("validated installed-bundle request"),
        &request.manifest_hash,
    )?;
    bind_authorized(
        state,
        acting,
        binding_capability::INSTALLED,
        Vec::new(),
        request.into(),
        consumer,
    )
    .await
}

/// Bind a retained manifest to one project identity on this node: every
/// revision of that project whose signed item names the manifest, and whose
/// signer the node trusts for the project, uses this one binding. No consumer
/// item is resolved and no snapshot or path participates; the manifest must
/// already be retained. The declaring item's kind contract (file shape and
/// large-content grant) is enforced for each revision by launch admission.
pub async fn bind_project_product(
    state: Arc<AppState>,
    context: HandlerContext,
    request: BindRequest,
) -> anyhow::Result<BindResponse> {
    let acting = acting_key(&context)?;
    ensure_unselected_bind_request(&request, BindConsumerKind::ProjectProduct)?;
    let project = request
        .project_identity
        .as_deref()
        .expect("validated project-product request")
        .parse::<ryeos_state::project_identity::ProjectIdentity>()?;
    let project_owner = project.owner().to_string();
    let consumer = ResolvedConsumer {
        authority: ryeos_state::objects::ExternalContentConsumerAuthority::project_product(project),
        contract: None,
    };
    bind_authorized(
        state,
        acting,
        binding_capability::PROJECT_PRODUCT,
        vec![Some(project_owner)],
        request.into(),
        consumer,
    )
    .await
}

fn ensure_unselected_bind_request(
    request: &BindRequest,
    expected_kind: BindConsumerKind,
) -> anyhow::Result<()> {
    request.validate_consumer_request()?;
    if request.consumer_kind != expected_kind {
        bail!("external-content binding used the wrong consumer preparation owner");
    }
    if request.product_selections.is_some() {
        bail!("selected external-content binding requires exact D1 preparation");
    }
    Ok(())
}

/// Bind an independently staged literal manifest against an exact selected
/// consumer. The selections are authenticated again against the prepared D1;
/// an absent, partial, or different batch is never interpreted as D0 authority.
pub async fn bind_selected_literal_resolution(
    state: Arc<AppState>,
    context: HandlerContext,
    capability: &'static str,
    request: BindRequest,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<BindResponse> {
    let subject = selected_bind_subject(&request)?;
    let selections = request
        .product_selections
        .as_deref()
        .expect("selected binding subject requires selections");
    let product_owner = request
        .product_owner_principal
        .as_deref()
        .expect("selected binding validation requires product owner");
    product_composition::verify_recovered_selections(
        &state,
        resolution,
        &subject,
        product_owner,
        selections,
    )?;
    let publication = BindPublicationRequest {
        staging_id: request.staging_id,
        request_digest: request.request_digest,
        manifest_hash: request.manifest_hash,
        consumer_ref: request.consumer_ref,
    };
    let product_owner_identity = identity_of_key(
        &state,
        product_owner.strip_prefix("fp:").unwrap_or(product_owner),
    )?;
    bind_prepared_resolution(
        state,
        context,
        capability,
        vec![product_owner_identity],
        resolution,
        &subject,
        publication,
        Some(request.consumer_kind),
    )
    .await
}

fn selected_bind_subject(
    request: &BindRequest,
) -> anyhow::Result<ryeos_engine::contracts::SubjectResolutionAuthority> {
    request.validate_consumer_request()?;
    if request.product_selections.is_none() {
        bail!("selected literal binding has no product selections");
    }
    Ok(match request.consumer_kind {
        BindConsumerKind::InstalledBundle => {
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        }
        BindConsumerKind::PinnedProject => {
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: request
                    .project_snapshot_hash
                    .clone()
                    .expect("validated pinned-project request"),
            }
        }
        BindConsumerKind::ProjectProduct => {
            bail!("a project-product binding carries no product selections")
        }
    })
}

async fn bind_prepared_resolution(
    state: Arc<AppState>,
    context: HandlerContext,
    capability: &'static str,
    other_owners: Vec<Option<String>>,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject: &ryeos_engine::contracts::SubjectResolutionAuthority,
    request: BindPublicationRequest,
    expected_kind: Option<BindConsumerKind>,
) -> anyhow::Result<BindResponse> {
    let acting = acting_key(&context)?;
    bind_prepared_resolution_authorized(
        state,
        acting,
        capability,
        other_owners,
        resolution,
        subject,
        request,
        expected_kind,
    )
    .await
}

/// Shared binding mechanics after the distinct public-local or exact-product
/// entrypoint has authenticated its owner. Never infer this authority from a
/// manifest, staged bytes, or a caller-supplied principal.
async fn bind_prepared_resolution_authorized(
    state: Arc<AppState>,
    acting: String,
    capability: &'static str,
    other_owners: Vec<Option<String>>,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject: &ryeos_engine::contracts::SubjectResolutionAuthority,
    request: BindPublicationRequest,
    expected_kind: Option<BindConsumerKind>,
) -> anyhow::Result<BindResponse> {
    // Only selected consumers reach this owner: their product selections keep
    // them generation-scoped.
    let consumer_authority =
        crate::external_content_admission::generation_scoped_consumer_authority(
            resolution, subject,
        )?;
    ensure_bind_consumer_kind(expected_kind, &consumer_authority)?;
    let consumer = resolve_external_content_consumer_from_resolution(
        &state,
        resolution,
        consumer_authority,
        &request.manifest_hash,
    )?;
    bind_authorized(state, acting, capability, other_owners, request, consumer).await
}

fn ensure_bind_consumer_kind(
    expected_kind: Option<BindConsumerKind>,
    consumer_authority: &ryeos_state::objects::ExternalContentConsumerAuthority,
) -> anyhow::Result<()> {
    match (expected_kind, consumer_authority) {
        (None, _)
        | (
            Some(BindConsumerKind::InstalledBundle),
            ryeos_state::objects::ExternalContentConsumerAuthority::InstalledBundle { .. },
        )
        | (
            Some(BindConsumerKind::PinnedProject),
            ryeos_state::objects::ExternalContentConsumerAuthority::PinnedProject { .. },
        )
        | (
            Some(BindConsumerKind::ProjectProduct),
            ryeos_state::objects::ExternalContentConsumerAuthority::ProjectProduct { .. },
        ) => {}
        _ => {
            bail!("selected external-content consumer source differs from the bind request")
        }
    }
    Ok(())
}

/// Bind an explicitly composed manifest using the same source-inclusive selected
/// resolution which will be checked by execution. Bundle consumers must not be
/// re-resolved here: that would discard their admitted product selections.
pub(super) async fn bind_selected_product_resolution(
    state: Arc<AppState>,
    context: HandlerContext,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    subject: &ryeos_engine::contracts::SubjectResolutionAuthority,
    imported: ImportResponse,
    product_owner: &str,
) -> anyhow::Result<BindResponse> {
    let acting = acting_key(&context)?;
    let product_owner = identity_of_key(
        &state,
        product_owner.strip_prefix("fp:").unwrap_or(product_owner),
    )?;
    let request = BindPublicationRequest {
        staging_id: imported.staging_id,
        request_digest: imported.request_digest,
        manifest_hash: imported.manifest_hash,
        consumer_ref: Some(resolution.root.resolved_ref.clone()),
    };
    bind_prepared_resolution_authorized(
        state,
        acting,
        binding_capability::COMPOSE,
        vec![product_owner],
        resolution,
        subject,
        request,
        None,
    )
    .await
}

/// Bind one component after a managed-activation caller has authenticated the
/// configured operator and retained the exact signed activation program. This
/// is not an API authorization boundary; it is the shared state transition
/// behind the separately authorized generic activation service.
pub async fn bind_managed_activation_component(
    state: Arc<AppState>,
    acting: String,
    activation: &crate::managed_external_content::ResolvedManagedExternalContentActivation,
    request: BindRequest,
) -> anyhow::Result<BindResponse> {
    if lillux::crypto::Fingerprint::parse(&acting).is_err()
        || request.consumer_ref.as_deref() != Some(activation.document.consumer_ref.as_str())
        || request.consumer_kind != BindConsumerKind::InstalledBundle
    {
        bail!("managed external-content binding authority is inconsistent");
    }
    ensure_unselected_bind_request(&request, BindConsumerKind::InstalledBundle)?;
    let consumer = resolve_installed_external_content_consumer(
        &state,
        &activation.document.consumer_ref,
        &request.manifest_hash,
    )?;
    bind_authorized(
        state,
        acting,
        binding_capability::ACTIVATE,
        Vec::new(),
        request.into(),
        consumer,
    )
    .await
}

/// Publication consumes an already checked consumer, not public source-location
/// controls. Keep those controls out of the shared mutation owner.
struct BindPublicationRequest {
    staging_id: String,
    request_digest: String,
    manifest_hash: String,
    consumer_ref: Option<String>,
}

impl From<BindRequest> for BindPublicationRequest {
    fn from(request: BindRequest) -> Self {
        Self {
            staging_id: request.staging_id,
            request_digest: request.request_digest,
            manifest_hash: request.manifest_hash,
            consumer_ref: request.consumer_ref,
        }
    }
}

async fn bind_authorized(
    state: Arc<AppState>,
    acting: String,
    capability: &'static str,
    other_owners: Vec<Option<String>>,
    request: BindPublicationRequest,
    consumer: ResolvedConsumer,
) -> anyhow::Result<BindResponse> {
    if !lillux::valid_hash(&request.request_digest) || !lillux::valid_hash(&request.manifest_hash) {
        bail!("external-content bind request contains a non-canonical digest");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let current_binding_epoch = state
        .state_store
        .with_state_db(|db| db.external_content_binding_schema_epoch())?;
    if current_binding_epoch != Some(ryeos_state::objects::EXTERNAL_CONTENT_BINDING_SCHEMA_EPOCH) {
        // A fresh node has no binding epoch until its first bind. Publish that
        // epoch under the same barrier -> exclusive-CAS order used by
        // maintenance, before this request acquires its ordinary shared CAS
        // guard. Predecessor epochs still fail closed and require the explicit
        // stopped-node reset ceremony.
        let _permit = state
            .write_barrier
            .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
            .map_err(|error| {
                anyhow::anyhow!("cannot acquire external-content epoch write permit: {error:#}")
            })?;
        let epoch_guard = authority.acquire_exclusive_guard(true)?;
        state
            .state_store
            .with_state_db(|db| db.ensure_current_external_content_binding_epoch(&epoch_guard))?;
    }
    let guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let store = authority.large_object_store()?;
    let manifest_value = cas
        .get_object(&request.manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("external-content bind target is absent"))?;
    let manifest_kind = manifest_value
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("external-content bind target has no manifest kind"))?;
    if consumer.authority.consumer_ref() != request.consumer_ref.as_deref() {
        bail!("resolved external-content consumer contradicts the bind request");
    }
    let target_node_fingerprint = state.identity.fingerprint().to_owned();
    let binding_subject_id =
        ryeos_state::objects::ExternalContentBinding::derive_binding_subject_id(
            &request.manifest_hash,
            manifest_kind,
            &consumer.authority,
            &target_node_fingerprint,
        )?;
    let publication_key =
        ryeos_state::DurableCasPublicationKey::external_content_import(&request.request_digest)?;
    let recovery = authority.require_recovery()?;
    // Take the generic publication barrier before the per-stage lock and keep
    // that order through the complete bind. Imports use the same order while
    // creating/capturing a stage. Besides fencing the binding head used by the
    // idempotent proof below, this prevents duplicate bind retries from each
    // retaining one stage lock while waiting on the other's publication
    // permit.
    let _publication_permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire external-content binding write permit: {error:#}")
        })?;
    // The stage is opened under the key that holds it. Whether this call may
    // act on that stage was judged at the gate, against the stage's record.
    let stage_owner = recovery
        .durable_cas_upload_owner(&request.staging_id)?
        .ok_or_else(|| anyhow::anyhow!("external-content bind stage is absent"))?;
    let mut stage =
        recovery.open_durable_cas_upload_admitted(&guard, &request.staging_id, &stage_owner)?;
    stage.ensure_publication_contract(&publication_key, None)?;
    // The identity of every record the call acted on, as the gate judged it:
    // the stage, then the other records the service named.
    let mut bound_owners = vec![identity_of_key(&state, &stage_owner)?];
    bound_owners.extend(other_owners);

    if let Some(current) = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref(BINDING_HEAD_NAMESPACE, &binding_subject_id))?
    {
        let current_value = cas
            .get_object(&current.target_hash)?
            .ok_or_else(|| anyhow::anyhow!("current external-content binding is absent"))?;
        let current_binding =
            ryeos_state::objects::ExternalContentBinding::from_value(&current_value)?;
        if current_binding.state == ryeos_state::objects::ExternalContentBindingState::Active
            && current_binding.binding_subject_id == binding_subject_id
            && current_binding.manifest_hash == request.manifest_hash
            && current_binding.manifest_kind == manifest_kind
            && current_binding.consumer == consumer.authority
            && current_binding.target_node_fingerprint == target_node_fingerprint
            && current_binding.authorized_by == acting
            && current_binding.authorized_capability == capability
            && current_binding.bound_owners == bound_owners
        {
            settle_current_binding_receipt(&mut stage, &guard, &current.target_hash)?;
            return Ok(BindResponse {
                binding_subject_id,
                binding_id: current_binding.binding_id,
                binding_hash: current.target_hash,
                manifest_hash: request.manifest_hash,
                consumer_ref: consumer.authority.consumer_ref().map(str::to_owned),
                publisher_fingerprint: consumer
                    .authority
                    .publisher_fingerprint()
                    .map(str::to_owned),
                project_identity: consumer.authority.project().map(ToString::to_string),
                idempotent: true,
            });
        }
    }
    if let Some(binding_hash) = stage.admitted_target_hash() {
        let current = state.state_store.with_state_db(|db| {
            db.read_generic_head_ref(BINDING_HEAD_NAMESPACE, &binding_subject_id)
        })?;
        if current.as_ref().map(|head| head.target_hash.as_str()) != Some(binding_hash) {
            bail!("admitted external-content binding receipt is not the current signed head");
        }
        let admitted_value = cas
            .get_object(binding_hash)?
            .ok_or_else(|| anyhow::anyhow!("admitted external-content binding is absent"))?;
        let admitted_binding =
            ryeos_state::objects::ExternalContentBinding::from_value(&admitted_value)?;
        if !binding_authorizes_consumer(
            &admitted_binding,
            &binding_subject_id,
            &request.manifest_hash,
            &consumer.authority,
            &target_node_fingerprint,
            manifest_kind,
        )? || admitted_binding.authorized_by != acting
            || admitted_binding.authorized_capability != capability
            || admitted_binding.bound_owners != bound_owners
        {
            bail!("admitted import receipt belongs to a predecessor binding authorization");
        }
        return Ok(BindResponse {
            binding_subject_id,
            binding_id: admitted_binding.binding_id,
            binding_hash: binding_hash.to_owned(),
            manifest_hash: request.manifest_hash,
            consumer_ref: consumer.authority.consumer_ref().map(str::to_owned),
            publisher_fingerprint: consumer
                .authority
                .publisher_fingerprint()
                .map(str::to_owned),
            project_identity: consumer.authority.project().map(ToString::to_string),
            idempotent: true,
        });
    }

    stage.ensure_protects_object(&request.manifest_hash)?;
    let closure = match manifest_kind {
        ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND => {
            let manifest =
                ryeos_state::objects::ExternalContentManifestObject::from_value(&manifest_value)?;
            if consumer.contract.as_ref().is_some_and(|contract| {
                contract.declaration_kind
                    == ryeos_engine::external_content::ExternalContentKind::File
            }) && !manifest.is_file_shaped()
            {
                bail!("consumer declares a file realization but the staged manifest is a tree");
            }
            let verified =
                ryeos_state::VerifiedExternalContentClosure::load(&cas, &request.manifest_hash)?;
            let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                [request.manifest_hash.clone()],
                state
                    .node_policy
                    .require::<NodeObjectClosurePolicy>()?
                    .closure_limits()?,
            )?;
            if !closure.is_complete() || verified.manifest() != &manifest {
                bail!("external-content binding closure is incomplete");
            }
            closure
        }
        ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND => {
            let manifest = ryeos_state::objects::ExternalLargeContentManifestObject::from_value(
                &manifest_value,
            )?;
            if let Some(contract) = consumer.contract.as_ref() {
                let grant_max_total_bytes = contract.grant_max_total_bytes.ok_or_else(|| {
                    anyhow::anyhow!("consumer kind has no signed large-content grant")
                })?;
                if manifest.total_bytes > grant_max_total_bytes {
                    bail!(
                        "staged manifest exceeds the consumer kind's signed large-content ceiling"
                    );
                }
                if contract.declaration_kind
                    == ryeos_engine::external_content::ExternalContentKind::File
                    && !manifest.is_file_shaped()
                {
                    bail!("consumer declares a file realization but the staged manifest is a tree");
                }
            }
            for entry in &manifest.entries {
                if entry.file_sha256.is_some() {
                    stage.ensure_protects_large_object(
                        entry.file_sha256.as_deref().expect("checked large entry"),
                    )?;
                    store.verify_manifest_commitment(entry)?;
                }
            }
            let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                [request.manifest_hash.clone()],
                state
                    .node_policy
                    .require::<NodeObjectClosurePolicy>()?
                    .closure_limits()?,
            )?;
            if !closure.is_complete() {
                bail!("external-content binding closure is incomplete");
            }
            closure
        }
        other => bail!("external-content bind target has unsupported manifest kind `{other}`"),
    };
    let binding = ryeos_state::objects::ExternalContentBinding::active_for(
        request.manifest_hash.clone(),
        manifest_kind.to_owned(),
        consumer.authority.clone(),
        target_node_fingerprint,
        acting,
        capability.to_owned(),
        bound_owners,
    )?;
    // The shared CAS guard protects synchronous writes until a complete root
    // is published. Never root a not-yet-written object, nor duplicate its
    // transitive closure in the upload receipt: GC already follows typed edges.
    let binding_hash = cas.store_object(&binding.to_value()?)?;
    let binding_closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        &cas,
        [binding_hash.clone()],
        state
            .node_policy
            .require::<NodeObjectClosurePolicy>()?
            .closure_limits()?,
    )?;
    if !binding_closure.is_complete() {
        bail!("external-content binding closure is incomplete");
    }
    for hash in &binding_closure.large_object_hashes {
        stage.ensure_protects_large_object(hash)?;
    }
    stage.protect_cas_closure(&guard, [binding_hash.as_str()], std::iter::empty())?;
    debug_assert!(closure.object_hashes.contains(&request.manifest_hash));

    let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state.state_store.with_state_db(|db| {
        db.ensure_current_external_content_binding_epoch(&guard)?;
        let current = db.read_generic_head_ref(BINDING_HEAD_NAMESPACE, &binding_subject_id)?;
        if let Some(current) = current.as_ref()
            && current.target_hash == binding_hash
        {
            return Ok(());
        }
        db.advance_generic_head_ref(
            BINDING_HEAD_NAMESPACE,
            &binding_subject_id,
            &binding_hash,
            current.as_ref().map(|head| head.target_hash.as_str()),
            &signer,
            &guard,
        )
    })?;
    if let Err(error) = stage.finish_admitted(&guard, &binding_hash) {
        tracing::warn!(error = %format!("{error:#}"), staging_id = %request.staging_id, "binding head published while import receipt remained retryable");
    }
    Ok(BindResponse {
        binding_subject_id,
        binding_id: binding.binding_id,
        binding_hash,
        manifest_hash: request.manifest_hash,
        consumer_ref: consumer.authority.consumer_ref().map(str::to_owned),
        publisher_fingerprint: consumer
            .authority
            .publisher_fingerprint()
            .map(str::to_owned),
        project_identity: consumer.authority.project().map(ToString::to_string),
        idempotent: false,
    })
}

/// The caller has verified the exact current binding under the publication
/// barrier. Settle only its presented, principal-bound upload capability.
/// Import request identity commits acquisition, not a consumer: other stages
/// with the same request may bind the same immutable bytes to different Tools
/// or project generations. Never bulk-settle those stages as duplicate binds.
/// Abandoned stages remain subject to the existing explicit maintenance policy.
fn settle_current_binding_receipt(
    stage: &mut ryeos_state::DurableCasUploadStage,
    guard: &ryeos_state::CasMutationGuard,
    binding_hash: &str,
) -> anyhow::Result<()> {
    if let Some(admitted) = stage.admitted_target_hash() {
        if admitted != binding_hash {
            bail!(
                "external-content import receipt target contradicts the current idempotent binding"
            );
        }
        return Ok(());
    }
    // A fresh retry did not upload this already-current binding object.
    // Protect its exact root before settlement; GC traverses its typed closure.
    stage.protect_cas_closure(guard, std::iter::once(binding_hash), std::iter::empty())?;
    stage.finish_admitted(guard, binding_hash)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnregisterRequest {
    pub file_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnregisterResponse {
    pub file_sha256: String,
    /// A reference record existed and was removed. The file it named is not
    /// touched.
    pub unregistered: bool,
    /// The object is still resident because the store also owns a copy.
    pub still_resident_owned: bool,
}

/// Remove the reference record of one object held in place. The file in the
/// root is never touched. An execution that holds the object refuses it.
pub async fn unregister(
    state: Arc<AppState>,
    request: UnregisterRequest,
) -> anyhow::Result<UnregisterResponse> {
    if !lillux::valid_hash(&request.file_sha256) {
        bail!("unregister names a large object by its 64-hex sha256");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let _guard = authority.acquire_shared_guard()?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire external-content write permit: {error:#}")
        })?;
    let store = authority.large_object_store()?;
    let unregistered = store.unregister_reference(&request.file_sha256)?;
    let still_resident_owned = store.has_owned_object(&request.file_sha256)?;
    Ok(UnregisterResponse {
        file_sha256: request.file_sha256,
        unregistered,
        still_resident_owned,
    })
}

pub async fn scrub(state: Arc<AppState>) -> anyhow::Result<ScrubResponse> {
    let authority = state.state_store.pinned_state_authority()?;
    let _guard = authority.acquire_shared_guard()?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(crate::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            anyhow::anyhow!("cannot acquire external-content write permit: {error:#}")
        })?;
    let cas = authority.cas_store()?;
    let store = authority.large_object_store()?;
    let report = store.scrub_all()?;
    let mut bindings_verified = 0usize;
    let mut binding_findings = Vec::new();
    let heads = state
        .state_store
        .with_state_db(|db| db.list_generic_head_refs(BINDING_HEAD_NAMESPACE))?;
    for head in heads {
        let checked = (|| -> anyhow::Result<()> {
            let value = cas
                .get_object(&head.target_hash)?
                .ok_or_else(|| anyhow::anyhow!("binding head target is absent"))?;
            let binding = ryeos_state::objects::ExternalContentBinding::from_value(&value)?;
            if head.namespace != BINDING_HEAD_NAMESPACE || head.name != binding.binding_subject_id {
                bail!("binding head coordinates contradict the retained binding");
            }
            if binding.target_node_fingerprint != state.identity.fingerprint() {
                bail!("binding belongs to a different target node");
            }
            if binding.state == ryeos_state::objects::ExternalContentBindingState::Active {
                require_current_binding_authorizer(&state, &binding)?;
                let closure =
                    ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                        &cas,
                        [head.target_hash.clone()],
                        state
                            .node_policy
                            .require::<NodeObjectClosurePolicy>()?
                            .closure_limits()?,
                    )?;
                if !closure.is_complete() {
                    bail!("active external-content binding closure is incomplete");
                }
                let manifest_value = cas
                    .get_object(&binding.manifest_hash)?
                    .ok_or_else(|| anyhow::anyhow!("active binding manifest is absent"))?;
                if manifest_value
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    != Some(binding.manifest_kind.as_str())
                {
                    bail!("active binding manifest kind changed");
                }
                match binding.manifest_kind.as_str() {
                    ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND => {
                        ryeos_state::VerifiedExternalContentClosure::load(
                            &cas,
                            &binding.manifest_hash,
                        )?;
                    }
                    ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND => {
                        let manifest =
                            ryeos_state::objects::ExternalLargeContentManifestObject::from_value(
                                &manifest_value,
                            )?;
                        for entry in &manifest.entries {
                            if entry.file_sha256.is_some() {
                                store.verify_manifest_commitment(entry)?;
                            }
                        }
                    }
                    _ => bail!("active binding names an unsupported manifest kind"),
                }
            }
            Ok(())
        })();
        match checked {
            Ok(()) => bindings_verified = bindings_verified.saturating_add(1),
            Err(error) => binding_findings.push(BindingIntegrityFinding {
                binding_subject_id: head.name,
                binding_hash: head.target_hash,
                error: format!("{error:#}"),
            }),
        }
    }
    let abandoned_staging_removed = store.sweep_abandoned_staging()?;
    Ok(ScrubResponse {
        objects_verified: report.objects_verified,
        bytes_verified: report.bytes_verified,
        object_findings: report.findings,
        objects_quarantined: report.quarantined,
        bindings_verified,
        binding_findings,
        abandoned_staging_removed,
    })
}

/// Explicit stopped-node discard of the large-object quarantine scrub fills.
/// The caller holds the node StateLock; this pins and locks the runtime
/// namespace for the whole purge, so no daemon or other maintainer can
/// lease, scrub or ingest meanwhile. `dry_run` only counts. A node that has
/// never created the store purges nothing.
pub fn purge_quarantined_large_objects(
    config: &ryeos_node_runtime::config::Config,
    _state_lock: &ryeos_node_runtime::state_lock::StateLock,
    dry_run: bool,
) -> anyhow::Result<ryeos_state::LargeObjectQuarantinePurgeReport> {
    let runtime_dir = config.runtime_state_dir();
    let runtime = lillux::PinnedDirectory::open(&runtime_dir)?
        .with_context(|| format!("runtime state is absent: {}", runtime_dir.display()))?;
    let _namespace = runtime
        .lock_exclusive()
        .context("lock runtime state namespace for large-object quarantine purge")?;
    match ryeos_state::LargeObjectStore::open_under(&runtime)? {
        Some(store) => store.purge_quarantine(dry_run),
        None => Ok(ryeos_state::LargeObjectQuarantinePurgeReport {
            dry_run,
            ..Default::default()
        }),
    }
}

pub async fn release(
    state: Arc<AppState>,
    context: HandlerContext,
    request: ReleaseRequest,
) -> anyhow::Result<ReleaseResponse> {
    let operator_fingerprint = acting_key(&context)?;
    if !lillux::valid_hash(&request.binding_subject_id)
        || request
            .binding_subject_id
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
    {
        bail!("external-content release binding_subject_id is not a canonical digest");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let worker_state = state.clone();
    let binding_subject_id = request.binding_subject_id;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (command_tx, command_rx) = std::sync::mpsc::sync_channel(1);
    let worker = tokio::task::spawn_blocking(move || {
        let guard = match authority.acquire_shared_guard() {
            Ok(guard) => guard,
            Err(error) => {
                let _ = ready_tx.send(Err(format!("{error:#}")));
                return Err(error).context("acquire external-content release authority");
            }
        };
        let _ = ready_tx.send(Ok(()));
        match command_rx.recv() {
            Ok(ReleaseWorkerCommand::Run) => release_under_guard(
                &worker_state,
                &authority,
                &guard,
                &binding_subject_id,
                &operator_fingerprint,
            ),
            Ok(ReleaseWorkerCommand::Abort) | Err(_) => {
                bail!("external-content release aborted before publication")
            }
        }
    });
    ready_rx
        .await
        .context("external-content release worker stopped before acquiring authority")?
        .map_err(anyhow::Error::msg)?;
    if let Err(error) = state
        .write_barrier
        .quiesce(lillux::time::Duration::from_secs(30))
        .await
        .context("quiesce launches before external-content binding release")
    {
        let _ = command_tx.send(ReleaseWorkerCommand::Abort);
        let _ = worker.await;
        return Err(error);
    }
    let _resume = ResumeWriteBarrier(state.write_barrier.clone());
    command_tx
        .send(ReleaseWorkerCommand::Run)
        .context("external-content release worker stopped before publication")?;
    worker
        .await
        .context("external-content release worker panicked")?
}

enum ReleaseWorkerCommand {
    Run,
    Abort,
}

fn release_under_guard(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    binding_subject_id: &str,
    operator_fingerprint: &str,
) -> anyhow::Result<ReleaseResponse> {
    let cas = authority.cas_store()?;
    let current = state
        .state_store
        .with_state_db(|db| db.read_generic_head_ref(BINDING_HEAD_NAMESPACE, binding_subject_id))?
        .ok_or_else(|| anyhow::anyhow!("external-content binding does not exist"))?;
    let value = cas
        .get_object(&current.target_hash)?
        .ok_or_else(|| anyhow::anyhow!("external-content binding head target is absent"))?;
    let active = ryeos_state::objects::ExternalContentBinding::from_value(&value)?;
    if active.binding_subject_id != binding_subject_id {
        bail!("external-content binding head identity is inconsistent");
    }
    if active.state == ryeos_state::objects::ExternalContentBindingState::Released {
        return Ok(ReleaseResponse {
            binding_subject_id: active.binding_subject_id,
            binding_id: active.binding_id,
            binding_hash: current.target_hash,
            manifest_hash: active.manifest_hash,
            consumer_ref: active.consumer.consumer_ref().map(str::to_owned),
            publisher_fingerprint: active.consumer.publisher_fingerprint().map(str::to_owned),
            project_identity: active.consumer.project().map(ToString::to_string),
            idempotent: true,
        });
    }
    let released = ryeos_state::objects::ExternalContentBinding::released_from(
        &active,
        operator_fingerprint.to_owned(),
        binding_capability::RELEASE.to_owned(),
    )?;
    let mut stage = authority
        .require_recovery()?
        .begin_staged_cas_roots_admitted(guard, "external-content-binding-release")?;
    let released_hash = stage.store_object_admitted(guard, &cas, &released.to_value()?)?;
    let signer = crate::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state.state_store.with_state_db(|db| {
        // As bind does: never write a current-schema object into a namespace
        // whose epoch is not this binary's.
        db.ensure_current_external_content_binding_epoch(guard)?;
        db.advance_generic_head_ref(
            BINDING_HEAD_NAMESPACE,
            binding_subject_id,
            &released_hash,
            Some(&current.target_hash),
            &signer,
            guard,
        )
    })?;
    if let Err(error) = stage.finish_admitted(guard) {
        tracing::warn!(error = %format!("{error:#}"), %binding_subject_id, "released binding head published while temporary root remained recoverable");
    }
    Ok(ReleaseResponse {
        binding_subject_id: released.binding_subject_id,
        binding_id: released.binding_id,
        binding_hash: released_hash,
        manifest_hash: released.manifest_hash,
        consumer_ref: released.consumer.consumer_ref().map(str::to_owned),
        publisher_fingerprint: released.consumer.publisher_fingerprint().map(str::to_owned),
        project_identity: released.consumer.project().map(ToString::to_string),
        idempotent: false,
    })
}

struct ResumeWriteBarrier(Arc<crate::write_barrier::WriteBarrier>);

impl Drop for ResumeWriteBarrier {
    fn drop(&mut self) {
        self.0.resume();
    }
}

#[derive(Debug, thiserror::Error)]
#[error("external-content consumer has no active operator binding")]
pub struct BindingNotActive;

pub fn require_active_binding(
    state: &AppState,
    cas: &lillux::CasStore,
    manifest_hash: &str,
    consumer: &ryeos_state::objects::ExternalContentConsumerAuthority,
) -> anyhow::Result<ryeos_state::objects::ExternalContentBinding> {
    let binding = require_active_binding_from_store(
        &state.state_store,
        cas,
        manifest_hash,
        consumer,
        state.identity.fingerprint(),
    )?;
    require_current_binding_authorizer(state, &binding)?;
    Ok(binding)
}

/// The live check on a binding's authorizer, made at every use of the
/// binding: its key is still active, still acts for an identity, and that
/// identity still holds the capability the binding was written under, judged
/// by the one check against its grant as it stands now. A refusal names which
/// of the three failed.
pub fn require_current_binding_authorizer(
    state: &AppState,
    binding: &ryeos_state::objects::ExternalContentBinding,
) -> anyhow::Result<()> {
    use ryeos_runtime::grant_check::Owner;
    let key = format!("fp:{}", binding.authorized_by);
    // The capability is judged at each record the bind acted on, as the gate
    // judged it then, so a grant narrowed after the bind is seen.
    let owners: Vec<Owner> = if binding.bound_owners.is_empty() {
        vec![Owner::NoneDeclared]
    } else {
        binding
            .bound_owners
            .iter()
            .map(|owner| match owner {
                Some(owner) => owner
                    .parse()
                    .map(Owner::Known)
                    .map_err(|error| anyhow::anyhow!("a bound owner is not an identity: {error}")),
                None => Ok(Owner::NoneDeclared),
            })
            .collect::<anyhow::Result<_>>()?
    };
    for owner in owners {
        crate::launch_authority::admit_launch(
            state,
            &crate::launch_authority::LaunchInputs {
                acting_principal: key.clone(),
                capabilities: vec![binding.authorized_capability.clone()],
                owner: Ok(owner),
                request_facts: None,
            },
        )
        .map_err(|refusal| {
            anyhow::anyhow!(
                "external-content binding `{}` (subject `{}`): its authorizing key {key} no longer holds `{}` over what it bound: {refusal}",
                binding.binding_id,
                binding.binding_subject_id,
                binding.authorized_capability
            )
        })?;
    }
    Ok(())
}

/// Verify the exact active binding using only the state authority that owns
/// it. This keeps recovery validation independent of the broader daemon
/// composition while preserving the same binding checks used at launch.
pub fn require_active_binding_from_store(
    state_store: &crate::state_store::StateStore,
    cas: &lillux::CasStore,
    manifest_hash: &str,
    consumer: &ryeos_state::objects::ExternalContentConsumerAuthority,
    target_node_fingerprint: &str,
) -> anyhow::Result<ryeos_state::objects::ExternalContentBinding> {
    active_binding_from_store(
        state_store,
        cas,
        manifest_hash,
        consumer,
        target_node_fingerprint,
    )?
    .map(|(_, binding)| binding)
    .ok_or_else(|| BindingNotActive.into())
}

/// Inspect one exact consumer binding without changing its head or retaining
/// any CAS root. Absence and a well-formed released head are ordinary
/// not-ready states; corrupt or contradictory retained authority is an error.
pub fn active_binding_from_store(
    state_store: &crate::state_store::StateStore,
    cas: &lillux::CasStore,
    manifest_hash: &str,
    consumer: &ryeos_state::objects::ExternalContentConsumerAuthority,
    target_node_fingerprint: &str,
) -> anyhow::Result<Option<(String, ryeos_state::objects::ExternalContentBinding)>> {
    let manifest_kind = cas
        .get_object(manifest_hash)?
        .and_then(|value| {
            value
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .ok_or_else(|| anyhow::anyhow!("external-content binding manifest is absent or untyped"))?;
    let binding_subject_id =
        ryeos_state::objects::ExternalContentBinding::derive_binding_subject_id(
            manifest_hash,
            &manifest_kind,
            consumer,
            target_node_fingerprint,
        )?;
    let Some(head) = state_store.with_state_db(|db| {
        db.read_generic_head_ref(BINDING_HEAD_NAMESPACE, &binding_subject_id)
    })?
    else {
        return Ok(None);
    };
    if head.signer != target_node_fingerprint {
        bail!("external-content binding head is not signed by the target node");
    }
    let value = cas
        .get_object(&head.target_hash)?
        .ok_or_else(|| anyhow::anyhow!("external-content binding head target is absent"))?;
    let binding = ryeos_state::objects::ExternalContentBinding::from_value(&value)?;
    if !binding_authorizes_consumer(
        &binding,
        &binding_subject_id,
        manifest_hash,
        consumer,
        target_node_fingerprint,
        &manifest_kind,
    )? {
        return Ok(None);
    }
    Ok(Some((head.target_hash, binding)))
}

fn binding_authorizes_consumer(
    binding: &ryeos_state::objects::ExternalContentBinding,
    binding_subject_id: &str,
    manifest_hash: &str,
    consumer: &ryeos_state::objects::ExternalContentConsumerAuthority,
    target_node_fingerprint: &str,
    manifest_kind: &str,
) -> anyhow::Result<bool> {
    if binding.binding_subject_id != binding_subject_id
        || binding.manifest_hash != manifest_hash
        || &binding.consumer != consumer
        || binding.target_node_fingerprint != target_node_fingerprint
        || binding.manifest_kind != manifest_kind
    {
        bail!("external-content binding does not authorize this consumer");
    }
    match binding.state {
        ryeos_state::objects::ExternalContentBindingState::Active => Ok(true),
        ryeos_state::objects::ExternalContentBindingState::Released => Ok(false),
    }
}

struct ResolvedConsumer {
    authority: ryeos_state::objects::ExternalContentConsumerAuthority,
    /// The resolved consumer item's declaration and kind grant. Absent for a
    /// project-product binding, which resolves no consumer item.
    contract: Option<ResolvedConsumerContract>,
}

struct ResolvedConsumerContract {
    declaration_kind: ryeos_engine::external_content::ExternalContentKind,
    grant_max_total_bytes: Option<u64>,
}

fn capture_content_import(
    request: &FilesystemImportRequest,
    limits: &ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits,
    content_tier: &ryeos_node_runtime::node_policy::sections::external_content::ContentTierLimits,
    source_root: &lillux::PinnedDirectory,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    guard: &ryeos_state::CasMutationGuard,
    cas: &lillux::CasStore,
    stage: &mut ryeos_state::DurableCasUploadStage,
    request_digest: String,
) -> anyhow::Result<ImportResponse> {
    if limits.max_entries > content_tier.max_entries {
        anyhow::bail!(
            "external-content import limit max_entries {} is above content_tier.max_entries {}",
            limits.max_entries,
            content_tier.max_entries
        );
    }
    let mut budget = ryeos_state::LaunchCaptureBudget::bounded(
        limits.max_depth.min(ryeos_state::MAX_CAPTURE_DEPTH),
        limits.max_entries,
        limits
            .max_file_bytes
            .min(request.maximum_bytes)
            .min(content_tier.max_file_bytes),
        request.maximum_bytes.min(content_tier.max_total_bytes),
    )?
    .naming_bound_fields(
        (content_tier.max_file_bytes < limits.max_file_bytes.min(request.maximum_bytes))
            .then_some("content_tier.max_file_bytes"),
        (content_tier.max_total_bytes < request.maximum_bytes)
            .then_some("content_tier.max_total_bytes"),
    )
    .bounding_manifest(content_tier.max_manifest_bytes as u64);
    let capture_policy =
        ryeos_state::ExternalCapturePolicy::new(request.path.clone(), configured_ignore)?;
    let mut sink = DurableContentSink { _guard: guard, cas };
    let manifest = match request.shape {
        ImportShape::Tree => {
            let target = open_admitted_source_tree(source_root, &request.path)?;
            let manifest =
                ryeos_state::capture_tree(&target, &[], &capture_policy, &mut budget, &mut sink)?;
            target.ensure_path_binding()?;
            manifest
        }
        ImportShape::File => {
            let (parent, name) = open_file_parent(source_root, &request.path)?;
            let entry = parent
                .entry_no_follow(OsStr::new(name))?
                .ok_or_else(|| anyhow::anyhow!("external-content source file is unavailable"))?;
            if entry.entry_type != lillux::PinnedEntryType::Regular {
                bail!("external-content source file is not an admitted regular inode");
            }
            let manifest = ryeos_state::capture_file_at(
                &parent,
                OsStr::new(name),
                &request.path,
                &mut budget,
                &mut sink,
            )?;
            if let Some(expected) = request.expected_file_sha256.as_deref()
                && manifest.entries[0].blob_hash.as_deref() != Some(expected)
            {
                bail!(
                    "external-content source file expected {expected}, observed {}",
                    manifest.entries[0]
                        .blob_hash
                        .as_deref()
                        .unwrap_or("<missing>")
                );
            }
            parent.ensure_path_binding()?;
            manifest
        }
    };
    let manifest_hash = cas.store_object(&serde_json::to_value(&manifest)?)?;
    let verified = ryeos_state::VerifiedExternalContentClosure::load(cas, &manifest_hash)?;
    if verified.manifest() != &manifest {
        bail!("stored content manifest differs from captured value");
    }
    stage.protect_cas_closure(guard, [manifest_hash.as_str()], std::iter::empty())?;
    Ok(ImportResponse {
        staging_id: stage.staging_id().to_owned(),
        request_digest,
        manifest_hash,
        manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        entry_count: manifest.entry_count,
        total_bytes: manifest.total_bytes,
    })
}

fn capture_large_import(
    request: &FilesystemImportRequest,
    limits: &ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits,
    content_tier: &ryeos_node_runtime::node_policy::sections::external_content::ContentTierLimits,
    source_root: &lillux::PinnedDirectory,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
    guard: &ryeos_state::CasMutationGuard,
    cas: &lillux::CasStore,
    large_store: &ryeos_state::LargeObjectStore,
    stage: &mut ryeos_state::DurableCasUploadStage,
    request_digest: String,
    hold_in_place: Option<lillux::PinnedDirectoryIdentity>,
) -> anyhow::Result<ImportResponse> {
    let bounds = ryeos_state::LargeContentCaptureBounds {
        max_depth: limits.max_depth,
        max_entries: limits
            .max_entries
            .min(ryeos_state::objects::MAX_LARGE_CONTENT_MANIFEST_ENTRIES),
        max_file_bytes: limits.max_file_bytes.min(request.maximum_bytes),
        max_total_bytes: request.maximum_bytes,
        max_blob_file_bytes: content_tier.max_file_bytes,
        max_manifest_bytes: ryeos_state::MAX_CAPTURE_MANIFEST_BYTES,
    };
    let capture_policy = ryeos_state::LargeContentCapturePolicy::new(
        request.path.clone(),
        configured_ignore,
        bounds,
    )?;
    let mut sink = DurableLargeSink {
        guard,
        cas,
        stage,
        store: large_store,
        in_place: hold_in_place.map(|root_identity| InPlaceTarget {
            root_name: request.root.as_str(),
            root_identity,
        }),
    };
    let manifest = match request.shape {
        ImportShape::Tree => {
            let target = open_admitted_source_tree(source_root, &request.path)?;
            let manifest = ryeos_state::capture_large_tree(&target, &capture_policy, &mut sink)?;
            target.ensure_path_binding()?;
            manifest
        }
        ImportShape::File => {
            let (parent, file, source_identity) =
                open_pinned_source_file(source_root, &request.path)?;
            let manifest = ryeos_state::capture_large_file(
                file,
                source_identity,
                &request.path,
                request.expected_file_sha256.as_deref(),
                &capture_policy,
                &mut sink,
            )?;
            parent.ensure_path_binding()?;
            manifest
        }
    };
    for entry in &manifest.entries {
        if let Some(file_sha256) = entry.file_sha256.as_deref() {
            large_store.verify_manifest_commitment(entry)?;
            sink.stage.ensure_protects_large_object(file_sha256)?;
        }
    }
    let manifest_hash = cas.store_object(&manifest.to_value()?)?;
    let loaded = ryeos_state::objects::load_if_large_content_manifest(cas, &manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("stored large-content manifest changed kind"))?;
    if loaded != manifest {
        bail!("stored large-content manifest differs from captured value");
    }
    sink.stage
        .protect_cas_closure(guard, [manifest_hash.as_str()], std::iter::empty())?;
    Ok(ImportResponse {
        staging_id: sink.stage.staging_id().to_owned(),
        request_digest,
        manifest_hash,
        manifest_kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
        entry_count: manifest.entry_count,
        total_bytes: manifest.total_bytes,
    })
}

fn open_pinned_source_file(
    source_root: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<(
    lillux::PinnedDirectory,
    std::fs::File,
    ryeos_state::PinnedLargeObjectSourceIdentity,
)> {
    let (parent, name) = open_file_parent(source_root, relative)?;
    let entry = parent
        .entry_no_follow(OsStr::new(name))?
        .ok_or_else(|| anyhow::anyhow!("external-content source file is unavailable"))?;
    if entry.entry_type != lillux::PinnedEntryType::Regular {
        bail!("external-content source file is not an admitted regular inode");
    }
    let file = parent
        .open_regular(OsStr::new(name), false)?
        .ok_or_else(|| anyhow::anyhow!("external-content source file vanished"))?;
    parent.ensure_open_regular_same_mount(&file)?;
    let observed = lillux::observe_open_regular_file(&file)?;
    if !observed.matches_directory_entry(&entry) {
        bail!("external-content source file changed inode during admission");
    }
    let identity = ryeos_state::PinnedLargeObjectSourceIdentity {
        file: lillux::pinned_regular_file_identity(&file)?,
        size: observed.size(),
    };
    Ok((parent, file, identity))
}

fn open_admitted_source_tree(
    source_root: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<lillux::PinnedDirectory> {
    open_directory_relative(source_root, relative)
}

struct DurableContentSink<'a> {
    // This synchronous capture has no per-file acknowledgement. The guard
    // excludes GC until the verified completed manifest is durably rooted.
    _guard: &'a ryeos_state::CasMutationGuard,
    cas: &'a lillux::CasStore,
}

impl ryeos_state::ExternalContentBlobSink for DurableContentSink<'_> {
    fn store_file(
        &mut self,
        file: std::fs::File,
        path: &str,
        expected_size: u64,
    ) -> anyhow::Result<(String, u64)> {
        let outcome = self.cas.put_blob_from_open_regular_bounded(
            file,
            std::path::Path::new(path),
            ryeos_state::MAX_CAPTURE_FILE_BYTES,
        )?;
        if outcome.size != expected_size {
            bail!("external-content source file changed size during capture");
        }
        Ok((outcome.hash, outcome.size))
    }
}

fn resolve_installed_external_content_consumer(
    state: &AppState,
    requested_ref: &str,
    manifest_hash: &str,
) -> anyhow::Result<ResolvedConsumer> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(requested_ref)
        .map_err(|error| anyhow::anyhow!("invalid consumer ref: {error}"))?;
    if canonical.to_string() != requested_ref {
        bail!("external-content consumer ref must be canonical");
    }
    let resolution =
        state
            .engine
            .effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
                logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
                item_ref: canonical,
                expected_kind: None,
                project_root: None,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            })?;
    if resolution.effective_trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle
        || resolution.root.source_space != ryeos_engine::contracts::ItemSpace::Bundle
        || !matches!(
            &resolution.root.source_root,
            ryeos_engine::contracts::ItemSourceRoot::Bundle { .. }
        )
    {
        bail!("external-content consumer must be a trusted installed-bundle item");
    }
    let publisher_fingerprint = resolution
        .root
        .signer_fingerprint
        .clone()
        .ok_or_else(|| anyhow::anyhow!("trusted external-content consumer has no signer"))?;
    let consumer = ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
        resolution.root.resolved_ref.clone(),
        publisher_fingerprint,
    )?;
    resolve_external_content_consumer_from_resolution(state, &resolution, consumer, manifest_hash)
}

fn resolve_external_content_consumer_from_resolution(
    state: &AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    authority: ryeos_state::objects::ExternalContentConsumerAuthority,
    manifest_hash: &str,
) -> anyhow::Result<ResolvedConsumer> {
    if resolution
        .composed
        .derived
        .contains_key(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
    {
        bail!("external-content consumer was already realized before binding");
    }
    let consumer_ref = authority
        .consumer_ref()
        .ok_or_else(|| anyhow::anyhow!("external-content consumer resolution names no item"))?;
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(consumer_ref)?;
    let external_contract = state
        .engine
        .kinds
        .get(&canonical.kind)
        .and_then(|kind| kind.external_content_contract())
        .ok_or_else(|| anyhow::anyhow!("consumer kind has no signed external-content contract"))?;
    let grant_max_total_bytes = external_contract.large_content.as_ref().map(|large| {
        large
            .max_total_bytes
            .unwrap_or(ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES)
    });
    let declarations = ryeos_engine::external_content::external_content_declarations_for_binding(
        resolution,
        Some(external_contract),
        ryeos_engine::external_content::declaring_authority(resolution)?,
    )?
    .ok_or_else(|| anyhow::anyhow!("consumer does not declare external content"))?;
    let declaration = declarations.iter().find(|declaration| {
        declaration.mode == ryeos_engine::external_content::ExternalContentMode::Pinned
            && declaration.digest.as_deref() == Some(manifest_hash)
            && declaration.locator.is_none()
    });
    let declaration = declaration
        .ok_or_else(|| anyhow::anyhow!("consumer does not declare the staged manifest digest"))?;
    Ok(ResolvedConsumer {
        authority,
        contract: Some(ResolvedConsumerContract {
            declaration_kind: declaration.kind,
            grant_max_total_bytes,
        }),
    })
}

/// The root a large file is held in place in.
struct InPlaceTarget<'a> {
    root_name: &'a str,
    root_identity: lillux::PinnedDirectoryIdentity,
}

struct DurableLargeSink<'a> {
    guard: &'a ryeos_state::CasMutationGuard,
    cas: &'a lillux::CasStore,
    stage: &'a mut ryeos_state::DurableCasUploadStage,
    store: &'a ryeos_state::LargeObjectStore,
    /// Set when large files are registered by reference instead of copied.
    in_place: Option<InPlaceTarget<'a>>,
}

impl ryeos_state::ExternalLargeContentSink for DurableLargeSink<'_> {
    fn store_large_file(
        &mut self,
        file: std::fs::File,
        identity: ryeos_state::PinnedLargeObjectSourceIdentity,
        relative_path: &str,
        expected_sha256: Option<&str>,
    ) -> anyhow::Result<ryeos_state::IngestedLargeObject> {
        let ingested = match &self.in_place {
            Some(target) => self.store.register_reference(
                file,
                identity,
                ryeos_state::ReferenceSource {
                    root_name: target.root_name,
                    root_identity: target.root_identity,
                    relative_path,
                },
                expected_sha256,
            )?,
            None => {
                self.store
                    .ingest_open_regular(file, identity, relative_path, expected_sha256)?
            }
        };
        self.stage
            .protect_large_object_hash(self.guard, &ingested.file_sha256)?;
        Ok(ingested)
    }

    fn store_content_file(
        &mut self,
        file: std::fs::File,
        relative_path: &str,
        expected_size: u64,
    ) -> anyhow::Result<(String, u64)> {
        let capacity = usize::try_from(expected_size)
            .map_err(|_| anyhow::anyhow!("large-content file {relative_path} is too large"))?;
        let mut bytes = Vec::with_capacity(capacity);
        use std::io::Read as _;
        file.take(expected_size.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 != expected_size {
            bail!("large-content file {relative_path} changed size during CAS ingest");
        }
        // Like ordinary content capture, the held guard protects these bytes
        // until the completed manifest is rooted. Explicit large-file roots
        // remain in the receipt because binding proves their import authority.
        let hash = self.cas.store_blob(&bytes)?;
        Ok((hash, expected_size))
    }
}

fn import_request_digest(
    request: &FilesystemImportRequest,
    hold: &str,
    limits: &ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits,
    root_identity: &lillux::PinnedDirectoryIdentity,
    configured_ignore: &ryeos_state::ignore::IgnoreMatcher,
) -> anyhow::Result<String> {
    let canonical = lillux::canonical_json(&serde_json::json!({
        "request": {
            "path": request.path,
            "shape": match request.shape { ImportShape::File => "file", ImportShape::Tree => "tree" },
            "storage": match request.storage {
                ImportStorage::Content => "content",
                ImportStorage::LargeContent => "large_content",
            },
            "maximum_bytes": request.maximum_bytes,
            "expected_file_sha256": request.expected_file_sha256,
            "hold": hold,
        },
        "selected_root_identity": {
            "logical_name": request.root,
            "root_identity": root_identity,
        },
        "limits": limits,
        "capture_floor_rules": ryeos_state::project_sync::durable_content_capture_floor_rules(),
        "configured_ignore_patterns": configured_ignore.canonical_patterns(),
    }))?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

fn validate_relative_path(value: &str) -> anyhow::Result<()> {
    ryeos_state::objects::validate_canonical_project_relative_path(value)
}

fn open_directory_relative(
    base: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<lillux::PinnedDirectory> {
    let mut current = base.try_clone()?;
    for component in relative.split('/') {
        let child = current
            .open_child_directory(OsStr::new(component))?
            .ok_or_else(|| anyhow::anyhow!("external-content source directory is unavailable"))?;
        current.ensure_open_child_same_mount(&child)?;
        current = child;
    }
    Ok(current)
}

fn open_file_parent<'a>(
    base: &lillux::PinnedDirectory,
    relative: &'a str,
) -> anyhow::Result<(lillux::PinnedDirectory, &'a str)> {
    let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative));
    let parent = if parent.is_empty() {
        base.try_clone()?
    } else {
        open_directory_relative(base, parent)?
    };
    Ok((parent, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_any_call_acts_as_the_bare_key_fingerprint() {
        let fingerprint = "a".repeat(64);
        let capability = "ryeos.execute.service.external-content/import-filesystem";
        let scopes = vec![capability.to_string()];
        let proof = ryeos_runtime::authorizer::Authorizer::new()
            .check(
                &ryeos_runtime::grant_check::CallerGrant::at_gate(None, &scopes),
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(capability),
                &ryeos_runtime::grant_check::Target::undeclared(),
            )
            .unwrap();
        let context =
            HandlerContext::new(format!("fp:{fingerprint}"), scopes, true).with_gate_proof(proof);
        assert_eq!(require_every_owner(&context).unwrap(), fingerprint);
        let unproved = HandlerContext::new(format!("fp:{fingerprint}"), Vec::new(), true);
        assert!(require_every_owner(&unproved).is_err());
    }

    #[test]
    fn synchronous_import_roots_completed_manifest_not_each_blob() {
        for storage in [ImportStorage::Content, ImportStorage::LargeContent] {
            let temp = tempfile::tempdir().unwrap();
            let state_dir = temp.path().join("state");
            let source = temp.path().join("source");
            std::fs::create_dir_all(source.join("tree")).unwrap();
            for n in 0..16 {
                std::fs::write(source.join(format!("tree/file-{n}")), format!("file {n}")).unwrap();
            }
            let recovery = ryeos_state::RecoveryStore::from_runtime_state_dir(&state_dir).unwrap();
            let guard = ryeos_state::CasMutationGuard::acquire_shared(&state_dir).unwrap();
            let cas = lillux::CasStore::new(state_dir.join("cas"));
            let key =
                ryeos_state::DurableCasPublicationKey::external_content_import(&"a".repeat(64))
                    .unwrap();
            let mut stage = recovery
                .begin_durable_cas_upload_admitted(
                    &guard,
                    &"b".repeat(64),
                    "test-import",
                    &key,
                    None,
                )
                .unwrap();
            let root = lillux::PinnedDirectory::open(&source).unwrap().unwrap();
            let request = FilesystemImportRequest {
                root: "fixture".into(),
                path: "tree".into(),
                shape: ImportShape::Tree,
                storage,
                maximum_bytes: 4096,
                expected_file_sha256: None,
                hold: None,
            };
            let limits =
                ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits {
                    max_depth: 8,
                    max_entries: 32,
                    max_file_bytes: 4096,
                    max_total_bytes: 4096,
                    store_budget_bytes: 8192,
                    minimum_free_bytes: 0,
                };
            let tier =
                ryeos_node_runtime::node_policy::sections::external_content::ContentTierLimits {
                    max_entries: 32,
                    max_file_bytes: 4096,
                    max_total_bytes: 4096,
                    max_manifest_bytes: 65536,
                };
            let ignore = ryeos_state::ignore::IgnoreMatcher::from_config(
                &ryeos_state::ignore::IgnoreConfig { patterns: vec![] },
            )
            .unwrap();
            // Before a completed root is published, an interrupted synchronous
            // write is unacknowledged garbage, not a missing operational root.
            let orphan = cas.store_blob(b"interrupted capture").unwrap();
            assert!(
                recovery
                    .inspect_staged_cas_root_hashes_read_only()
                    .unwrap()
                    .blob_hashes
                    .is_empty()
            );
            let imported = match storage {
                ImportStorage::Content => capture_content_import(
                    &request,
                    &limits,
                    &tier,
                    &root,
                    &ignore,
                    &guard,
                    &cas,
                    &mut stage,
                    "a".repeat(64),
                )
                .unwrap(),
                ImportStorage::LargeContent => {
                    let runtime = lillux::PinnedDirectory::open(&state_dir).unwrap().unwrap();
                    let large =
                        ryeos_state::LargeObjectStore::open_or_create_under(&runtime).unwrap();
                    capture_large_import(
                        &request,
                        &limits,
                        &tier,
                        &root,
                        &ignore,
                        &guard,
                        &cas,
                        &large,
                        &mut stage,
                        "a".repeat(64),
                        None,
                    )
                    .unwrap()
                }
            };
            let roots = recovery.inspect_staged_cas_root_hashes_read_only().unwrap();
            assert_eq!(roots.object_hashes, vec![imported.manifest_hash.clone()]);
            assert!(roots.blob_hashes.is_empty());
            let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                roots.object_hashes,
                ryeos_state::object_closure::ObjectClosureLimits::default(),
            )
            .unwrap();
            assert!(closure.is_complete());
            assert_eq!(closure.blob_hashes.len(), 16);
            assert!(!closure.blob_hashes.contains(&orphan));
            let id = stage.staging_id().to_owned();
            drop(stage);
            recovery
                .open_durable_cas_upload_admitted(&guard, &id, &"b".repeat(64))
                .unwrap()
                .ensure_protects_object(&imported.manifest_hash)
                .unwrap();
        }
    }

    #[test]
    fn an_import_over_a_limit_is_refused_with_the_code_naming_that_limit() {
        use ryeos_state::caller_refusal::{
            CallerRefusal, EXTERNAL_CONTENT_DEPTH_LIMIT_EXCEEDED,
            EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED,
        };
        for storage in [ImportStorage::Content, ImportStorage::LargeContent] {
            for (max_depth, max_entries, expected) in [
                (8, 8, EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED),
                (2, 32, EXTERNAL_CONTENT_DEPTH_LIMIT_EXCEEDED),
            ] {
                let temp = tempfile::tempdir().unwrap();
                let state_dir = temp.path().join("state");
                let source = temp.path().join("source");
                std::fs::create_dir_all(source.join("tree/a/b/c")).unwrap();
                for n in 0..16 {
                    std::fs::write(source.join(format!("tree/file-{n}")), format!("file {n}"))
                        .unwrap();
                }
                let recovery =
                    ryeos_state::RecoveryStore::from_runtime_state_dir(&state_dir).unwrap();
                let guard = ryeos_state::CasMutationGuard::acquire_shared(&state_dir).unwrap();
                let cas = lillux::CasStore::new(state_dir.join("cas"));
                let key =
                    ryeos_state::DurableCasPublicationKey::external_content_import(&"a".repeat(64))
                        .unwrap();
                let mut stage = recovery
                    .begin_durable_cas_upload_admitted(
                        &guard,
                        &"b".repeat(64),
                        "test-import",
                        &key,
                        None,
                    )
                    .unwrap();
                let root = lillux::PinnedDirectory::open(&source).unwrap().unwrap();
                let request = FilesystemImportRequest {
                    root: "fixture".into(),
                    path: "tree".into(),
                    shape: ImportShape::Tree,
                    storage,
                    maximum_bytes: 4096,
                    expected_file_sha256: None,
                    hold: None,
                };
                let limits =
                    ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits {
                        max_depth,
                        max_entries,
                        max_file_bytes: 4096,
                        max_total_bytes: 4096,
                        store_budget_bytes: 8192,
                        minimum_free_bytes: 0,
                    };
                let tier =
                    ryeos_node_runtime::node_policy::sections::external_content::ContentTierLimits {
                        max_entries: 32,
                        max_file_bytes: 4096,
                        max_total_bytes: 4096,
                        max_manifest_bytes: 65536,
                    };
                let ignore = ryeos_state::ignore::IgnoreMatcher::from_config(
                    &ryeos_state::ignore::IgnoreConfig { patterns: vec![] },
                )
                .unwrap();
                let refused = match storage {
                    ImportStorage::Content => capture_content_import(
                        &request,
                        &limits,
                        &tier,
                        &root,
                        &ignore,
                        &guard,
                        &cas,
                        &mut stage,
                        "a".repeat(64),
                    )
                    .unwrap_err(),
                    ImportStorage::LargeContent => {
                        let runtime = lillux::PinnedDirectory::open(&state_dir).unwrap().unwrap();
                        let large =
                            ryeos_state::LargeObjectStore::open_or_create_under(&runtime).unwrap();
                        capture_large_import(
                            &request,
                            &limits,
                            &tier,
                            &root,
                            &ignore,
                            &guard,
                            &cas,
                            &large,
                            &mut stage,
                            "a".repeat(64),
                            None,
                        )
                        .unwrap_err()
                    }
                };
                assert_eq!(
                    CallerRefusal::in_chain(&refused),
                    Some(&expected),
                    "{storage:?} depth {max_depth} entries {max_entries}: {refused:#}"
                );
            }
        }
    }

    #[test]
    fn binding_retry_settles_only_its_presented_receipt_for_shared_content() {
        let temp = tempfile::tempdir().unwrap();
        let recovery = ryeos_state::RecoveryStore::from_runtime_state_dir(temp.path()).unwrap();
        let guard = ryeos_state::CasMutationGuard::acquire_shared(temp.path()).unwrap();
        let owner = "a".repeat(64);
        let key = ryeos_state::DurableCasPublicationKey::external_content_import(&"b".repeat(64))
            .unwrap();
        let first_binding = "c".repeat(64);
        let second_binding = "d".repeat(64);
        let mut first = recovery
            .begin_durable_cas_upload_admitted(
                &guard,
                &owner,
                "external-content-import",
                &key,
                None,
            )
            .unwrap();
        let mut second = recovery
            .begin_durable_cas_upload_admitted(
                &guard,
                &owner,
                "external-content-import",
                &key,
                None,
            )
            .unwrap();
        let first_id = first.staging_id().to_owned();
        let second_id = second.staging_id().to_owned();

        // Identical acquisition request, independent consumer binding targets.
        // Keep the second lock held: settling the first must neither inspect
        // nor wait for another caller's upload.
        settle_current_binding_receipt(&mut first, &guard, &first_binding).unwrap();
        assert_eq!(second.admitted_target_hash(), None);
        settle_current_binding_receipt(&mut second, &guard, &second_binding).unwrap();
        settle_current_binding_receipt(&mut first, &guard, &first_binding).unwrap();
        assert!(settle_current_binding_receipt(&mut first, &guard, &second_binding).is_err());
        drop(first);
        drop(second);
        for (id, target) in [(first_id, first_binding), (second_id, second_binding)] {
            let mut reopened = recovery
                .open_durable_cas_upload_admitted(&guard, &id, &owner)
                .unwrap();
            reopened.ensure_publication_contract(&key, None).unwrap();
            assert_eq!(reopened.admitted_target_hash(), Some(target.as_str()));
            settle_current_binding_receipt(&mut reopened, &guard, &target).unwrap();
        }
    }

    #[test]
    fn binding_request_consumer_coordinates_are_clean_cut() {
        let bundle = BindRequest {
            staging_id: "stage".to_owned(),
            request_digest: "a".repeat(64),
            manifest_hash: "b".repeat(64),
            consumer_ref: Some("worker:tests/profile".to_owned()),
            consumer_kind: BindConsumerKind::InstalledBundle,
            project_identity: None,
            project_snapshot_hash: None,
            project_path: None,
            product_selections: None,
            product_owner_principal: None,
        };
        assert!(bundle.validate_consumer_request().is_ok());
        let selection =
            ryeos_state::external_content::products::composition::ProductSelection {
                declaration_id: "runtime".to_owned(),
                witness_hash: "f".repeat(64),
                witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                qualification_hash: None,
                remote_testimony: None,
            };
        let selected_bundle = BindRequest {
            product_selections: Some(vec![selection.clone()]),
            product_owner_principal: Some(format!("fp:{}", "d".repeat(64))),
            ..bundle.clone()
        };
        assert!(selected_bundle.validate_consumer_request().is_ok());
        assert!(matches!(
            selected_bind_subject(&selected_bundle).unwrap(),
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        ));
        assert!(
            ensure_unselected_bind_request(&selected_bundle, BindConsumerKind::InstalledBundle)
                .is_err()
        );
        assert!(
            BindRequest {
                product_selections: Some(Vec::new()),
                product_owner_principal: Some(format!("fp:{}", "d".repeat(64))),
                ..bundle.clone()
            }
            .validate_consumer_request()
            .is_err()
        );
        // A pinned project is only for a consumer with product selections;
        // an unselected project consumer binds to its project identity.
        let project = BindRequest {
            consumer_kind: BindConsumerKind::PinnedProject,
            project_snapshot_hash: Some("c".repeat(64)),
            project_path: Some(std::path::PathBuf::from("/target/project")),
            ..bundle.clone()
        };
        assert!(project.validate_consumer_request().is_err());
        let selected_project = BindRequest {
            product_selections: Some(vec![selection.clone()]),
            product_owner_principal: Some(format!("fp:{}", "d".repeat(64))),
            ..project.clone()
        };
        assert!(selected_project.validate_consumer_request().is_ok());
        let project_identity = format!("pid:v1:{}/alpha", "9".repeat(64));
        let project_product = BindRequest {
            consumer_ref: None,
            consumer_kind: BindConsumerKind::ProjectProduct,
            project_identity: Some(project_identity.clone()),
            ..bundle.clone()
        };
        assert!(project_product.validate_consumer_request().is_ok());
        assert!(
            ensure_unselected_bind_request(&project_product, BindConsumerKind::ProjectProduct)
                .is_ok()
        );
        assert!(selected_bind_subject(&project_product).is_err());
        for invalid in [
            BindRequest {
                project_identity: None,
                ..project_product.clone()
            },
            BindRequest {
                project_identity: Some("alpha".to_owned()),
                ..project_product.clone()
            },
            BindRequest {
                consumer_ref: Some("tool:project/build".to_owned()),
                ..project_product.clone()
            },
            BindRequest {
                project_snapshot_hash: Some("c".repeat(64)),
                ..project_product.clone()
            },
            BindRequest {
                project_path: Some(std::path::PathBuf::from("/target/project")),
                ..project_product.clone()
            },
            BindRequest {
                product_selections: Some(vec![selection]),
                product_owner_principal: Some(format!("fp:{}", "d".repeat(64))),
                ..project_product.clone()
            },
            BindRequest {
                project_identity: Some(project_identity),
                ..bundle.clone()
            },
        ] {
            assert!(invalid.validate_consumer_request().is_err());
        }
        let parsed: BindRequest = serde_json::from_value(serde_json::json!({
            "staging_id": "stage",
            "request_digest": "a".repeat(64),
            "manifest_hash": "b".repeat(64),
            "consumer_kind": "project_product",
            "project_identity": format!("pid:v1:{}/alpha", "9".repeat(64)),
        }))
        .unwrap();
        parsed.validate_consumer_request().unwrap();
        assert!(matches!(
            selected_bind_subject(&selected_project).unwrap(),
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash
            } if snapshot_hash == "c".repeat(64)
        ));
        assert!(
            ensure_unselected_bind_request(&selected_project, BindConsumerKind::PinnedProject)
                .is_err()
        );
        assert!(
            BindRequest {
                project_path: None,
                ..selected_project.clone()
            }
            .validate_consumer_request()
            .is_err()
        );
        assert!(selected_bind_subject(&bundle).is_err());
        assert!(
            BindRequest {
                product_selections: Some(vec![
                    ryeos_state::external_content::products::composition::ProductSelection {
                        declaration_id: "runtime".to_owned(),
                        witness_hash: "f".repeat(64),
                        witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                        qualification_hash: None,
                        remote_testimony: None,
                    }
                ]),
                ..bundle.clone()
            }
            .validate_consumer_request()
            .is_err()
        );
        assert!(
            BindRequest {
                product_owner_principal: Some(format!("fp:{}", "d".repeat(64))),
                ..bundle
            }
            .validate_consumer_request()
            .is_err()
        );
    }

    #[test]
    fn selected_binding_consumer_kind_must_match_exact_resolution_source() {
        let installed = ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
            "tool:fixture/verify".to_owned(),
            "a".repeat(64),
        )
        .unwrap();
        let project = ryeos_state::objects::ExternalContentConsumerAuthority::pinned_project(
            "config:fixture/worker".to_owned(),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
            None,
        )
        .unwrap();
        let project_product =
            ryeos_state::objects::ExternalContentConsumerAuthority::project_product(
                format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap(),
            );
        ensure_bind_consumer_kind(Some(BindConsumerKind::InstalledBundle), &installed).unwrap();
        ensure_bind_consumer_kind(Some(BindConsumerKind::PinnedProject), &project).unwrap();
        ensure_bind_consumer_kind(Some(BindConsumerKind::ProjectProduct), &project_product)
            .unwrap();
        assert!(
            ensure_bind_consumer_kind(Some(BindConsumerKind::PinnedProject), &project_product)
                .is_err()
        );
        ensure_bind_consumer_kind(None, &installed).unwrap();
        assert!(
            ensure_bind_consumer_kind(Some(BindConsumerKind::InstalledBundle), &project).is_err()
        );
        assert!(
            ensure_bind_consumer_kind(Some(BindConsumerKind::PinnedProject), &installed).is_err()
        );
    }

    #[test]
    fn a_file_from_an_in_place_root_is_held_in_place_and_a_tree_is_refused() {
        use ryeos_node_runtime::node_policy::sections::external_content::{
            ExternalContentImportRoot, InPlaceRootPolicy,
        };
        let root_identity: lillux::PinnedDirectoryIdentity =
            serde_json::from_value(serde_json::json!({"filesystem": {"device": 7}, "inode": 11}))
                .unwrap();
        let root = |in_place| ExternalContentImportRoot {
            path: std::path::PathBuf::from("/opt/image"),
            root_identity,
            in_place,
        };
        let declared = root(Some(InPlaceRootPolicy {
            accept: vec!["measured".to_owned()],
        }));
        let plain = root(None);
        let request = |shape, storage, hold| FilesystemImportRequest {
            root: "image".to_owned(),
            path: "executable".to_owned(),
            shape,
            storage,
            maximum_bytes: 4096,
            expected_file_sha256: None,
            hold,
        };
        let file = |hold| request(ImportShape::File, ImportStorage::LargeContent, hold);
        let tree = |hold| request(ImportShape::Tree, ImportStorage::LargeContent, hold);

        // The root's own declaration decides when the request does not.
        match resolve_import_hold(&file(None), &declared).unwrap() {
            ResolvedHold::InPlace { accept } => assert_eq!(accept, ["measured"]),
            ResolvedHold::Owned => panic!("a declared root holds a file in place"),
        }
        assert!(matches!(
            resolve_import_hold(&file(None), &plain).unwrap(),
            ResolvedHold::Owned
        ));
        assert!(matches!(
            resolve_import_hold(&file(Some(ImportHold::Owned)), &declared).unwrap(),
            ResolvedHold::Owned
        ));
        // A root that did not declare it cannot be asked to hold in place.
        let error = resolve_import_hold(&file(Some(ImportHold::InPlace)), &plain)
            .err()
            .unwrap();
        assert!(error.to_string().contains("not declared for use in place"));
        // A tree is refused rather than half served; owned copies still work.
        for hold in [None, Some(ImportHold::InPlace)] {
            let error = resolve_import_hold(&tree(hold), &declared).err().unwrap();
            assert!(error.to_string().contains("only whole files"), "{error}");
        }
        assert!(matches!(
            resolve_import_hold(&tree(Some(ImportHold::Owned)), &declared).unwrap(),
            ResolvedHold::Owned
        ));
        // Small-content storage never holds in place.
        let content = request(ImportShape::File, ImportStorage::Content, None);
        assert!(resolve_import_hold(&content, &declared).is_err());
    }

    #[test]
    fn import_identity_is_path_free_and_commits_the_open_root_identity() {
        let request = FilesystemImportRequest {
            root: "models".to_owned(),
            path: "qwen".to_owned(),
            shape: ImportShape::Tree,
            storage: ImportStorage::Content,
            maximum_bytes: 4096,
            expected_file_sha256: None,
            hold: None,
        };
        let limits = ryeos_node_runtime::node_policy::sections::external_content::ExternalContentImportLimits {
            max_depth: 8,
            max_entries: 32,
            max_file_bytes: 4096,
            max_total_bytes: 4096,
            store_budget_bytes: 8192,
            minimum_free_bytes: 1024,
        };
        let ignore = crate::ignore::IgnoreMatcher::from_config(&crate::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap();
        let identity = |device: u64, inode: u64| -> lillux::PinnedDirectoryIdentity {
            serde_json::from_value(
                serde_json::json!({"filesystem": {"device": device}, "inode": inode}),
            )
            .unwrap()
        };
        let first =
            import_request_digest(&request, "owned", &limits, &identity(7, 11), &ignore).unwrap();
        let same_open_root =
            import_request_digest(&request, "owned", &limits, &identity(7, 11), &ignore).unwrap();
        let rebound_root =
            import_request_digest(&request, "owned", &limits, &identity(8, 11), &ignore).unwrap();
        assert_eq!(first, same_open_root);
        assert_ne!(first, rebound_root);
        let in_place =
            import_request_digest(&request, "in_place", &limits, &identity(7, 11), &ignore)
                .unwrap();
        assert_ne!(first, in_place);
    }

    #[test]
    fn source_tree_must_remain_on_the_admitted_mount() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("tree")).unwrap();
        let root = lillux::PinnedDirectory::open(directory.path())
            .unwrap()
            .unwrap();
        open_admitted_source_tree(&root, "tree").unwrap();
        #[cfg(target_os = "linux")]
        {
            let filesystem = lillux::PinnedDirectory::open(std::path::Path::new("/"))
                .unwrap()
                .unwrap();
            if let Some(proc) = filesystem.open_child_directory(OsStr::new("proc")).unwrap()
                && filesystem.ensure_open_child_same_mount(&proc).is_err()
            {
                assert!(open_admitted_source_tree(&filesystem, "proc").is_err());
            }
        }
    }

    #[test]
    fn import_capacity_reserves_allocation_units_and_file_identities() {
        let identities = 10 * IMPORT_ALLOCATION_UNITS_PER_ENTRY + IMPORT_FIXED_ALLOCATION_UNITS;
        let required = 100 + 1_000 + identities * 4_096;
        require_import_store_capacity(
            "fixture store",
            lillux::FilesystemCapacity {
                total_bytes: required,
                available_bytes: required,
                allocation_unit_bytes: 4_096,
                available_files: identities,
            },
            100,
            1_000,
            10,
        )
        .unwrap();
        for capacity in [
            lillux::FilesystemCapacity {
                total_bytes: required,
                available_bytes: required - 1,
                allocation_unit_bytes: 4_096,
                available_files: identities,
            },
            lillux::FilesystemCapacity {
                total_bytes: required,
                available_bytes: required,
                allocation_unit_bytes: 4_096,
                available_files: identities - 1,
            },
        ] {
            assert!(
                require_import_store_capacity("fixture store", capacity, 100, 1_000, 10).is_err()
            );
        }
    }

    #[test]
    fn retained_binding_projection_is_exact_and_release_is_not_ready() {
        let manifest_hash = "a".repeat(64);
        let publisher = "b".repeat(64);
        let consumer = "worker:tests/profile";
        let consumer_authority =
            ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
                consumer.to_owned(),
                publisher.clone(),
            )
            .unwrap();
        let target_node = "c".repeat(64);
        let active = ryeos_state::objects::ExternalContentBinding::active(
            manifest_hash.clone(),
            ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
            consumer_authority.clone(),
            target_node.clone(),
            "d".repeat(64),
            "e".repeat(64),
        )
        .unwrap();
        assert!(
            binding_authorizes_consumer(
                &active,
                &active.binding_subject_id,
                &manifest_hash,
                &consumer_authority,
                &target_node,
                ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            )
            .unwrap()
        );

        let released = ryeos_state::objects::ExternalContentBinding::released_from(
            &active,
            "f".repeat(64),
            "1".repeat(64),
        )
        .unwrap();
        assert!(
            !binding_authorizes_consumer(
                &released,
                &released.binding_subject_id,
                &manifest_hash,
                &consumer_authority,
                &target_node,
                ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            )
            .unwrap()
        );

        assert!(
            binding_authorizes_consumer(
                &active,
                &active.binding_subject_id,
                &manifest_hash,
                &ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
                    "worker:tests/other".to_owned(),
                    publisher.clone(),
                )
                .unwrap(),
                &target_node,
                ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            )
            .is_err()
        );
        let wrong_publisher = "2".repeat(64);
        assert!(
            binding_authorizes_consumer(
                &active,
                &active.binding_subject_id,
                &manifest_hash,
                &ryeos_state::objects::ExternalContentConsumerAuthority::installed_bundle(
                    consumer.to_owned(),
                    wrong_publisher,
                )
                .unwrap(),
                &target_node,
                ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            )
            .is_err()
        );
    }
}
