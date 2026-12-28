//! Operational stopped-node update from one pinned bundle catalog remote.
//!
//! Network authentication, closure transfer, and publication-policy admission
//! are kept behind a purpose-owned authority.  This coordinator owns the
//! security-sensitive ordering: resolve an immutable coordinate, fetch and
//! admit the *complete* prospective set, explicitly load offline operator
//! custody, and only then enter the stopped-node filesystem transaction.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use ryeos_app::bundle_publication::consumer::{
    CatalogRollback, ExactSetPlan, ResolvedSetCoordinate,
};
use ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest;
use ryeos_bundle_publication_contract::{
    MigrationDecision, NODE_BUNDLE_SELECTION_KIND, NODE_BUNDLE_SELECTION_SCHEMA,
    NodeBundleSelection,
};
use ryeos_state::objects::Attestation;
use serde::{Deserialize, Serialize};

/// A caller selects either an authenticated channel head with an optional
/// anti-race expectation, or one fully immutable catalog coordinate.  There is
/// deliberately no "latest", legacy ref, or individual-bundle variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "mode", rename_all = "snake_case")]
pub enum BundleSetUpdateSelection {
    Channel {
        set_name: String,
        channel: String,
        expected_catalog_publication_attestation_hash: Option<String>,
    },
    Exact {
        catalog_publication_attestation_hash: String,
        catalog_publication_hash: String,
        catalog_snapshot_hash: String,
        set_attestation_hash: String,
        set_hash: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoppedBundleSetUpdateRequest {
    pub schema: String,
    /// Closed operation discriminator; prevents a generic request document
    /// from being reinterpreted as this mutating stopped-node ceremony.
    pub operation: StoppedBundleSetUpdateOperation,
    /// Name from the node's signed operator remote configuration, never a URL.
    pub catalog_remote: String,
    pub catalog_namespace: String,
    pub selection: BundleSetUpdateSelection,
    /// Explicit operator custody. Environment/default-key discovery is not
    /// allowed for this mutating operation.
    pub operator_signing_key: PathBuf,
    /// Operator permission to select an exact coordinate below the node's
    /// catalog high-water. Only the command-line flag sets it; the request
    /// document cannot carry it.
    #[serde(skip)]
    pub allow_catalog_rollback: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoppedBundleSetUpdateOperation {
    StoppedExactSetUpdate,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoppedBundleSetUpdateReport {
    pub catalog_remote: String,
    pub catalog_namespace: String,
    pub coordinate: ResolvedSetCoordinateReport,
    pub catalog_publication_sequence: u64,
    /// Present when an explicitly allowed exact coordinate sits below the
    /// node's catalog high-water.
    pub catalog_rollback: Option<CatalogRollback>,
    pub selection_hash: String,
    pub installed_set_digest: String,
    /// The signed-set digest the update applied.
    pub bundle_set: String,
    pub actions: ExactSetActionCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedSetCoordinateReport {
    pub catalog_publication_attestation_hash: String,
    pub catalog_publication_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_attestation_hash: String,
    pub set_hash: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExactSetActionCounts {
    pub add: usize,
    pub replace: usize,
    pub remove: usize,
    pub keep: usize,
}

/// Product of remote resolution, exact closure transfer, current policy/trust
/// verification, complete prospective admission, and offline completion
/// signing. Implementations must use `consumer::{resolve_set_channel,
/// verify_curated_set, plan_fetch, plan_exact_set,
/// admit_node_bundle_selection}` and `prepare_bundle_set_init_completion`.
pub struct PreparedStoppedBundleSetUpdate {
    pub coordinate: ResolvedSetCoordinate,
    pub catalog_publication_sequence: u64,
    pub plan: ExactSetPlan,
    pub apply: StoppedBundleSetApplyRequest,
    pub installed_set_digest: String,
    /// The set a person signs for this update (bundle names and tree
    /// digests), which the command prints so the key's holder sees what it
    /// authorised.
    pub bundle_set: String,
}

/// Immutable local deployment authority produced with the operator key. Both
/// values are CAS-ready; callers store them under the returned hashes before
/// invoking consumer admission.
pub struct OfflineDeploymentSelection {
    pub selection: NodeBundleSelection,
    pub selection_hash: String,
    pub authorization: Attestation,
    pub authorization_hash: String,
}

pub struct OfflineDeploymentSelectionInput {
    pub target_identity: String,
    pub substrate_image_digest: String,
    pub substrate_protocol: u32,
    pub bundle_publication_policy_section_digest: String,
    pub node_policy_generation_digest: String,
    pub expected_active_selection: Option<String>,
    pub catalog_publication_sequence: u64,
    pub catalog_rollback: Option<CatalogRollback>,
    pub issued_at: String,
}

/// Load the exact stopped-node consumer authority from the fully verified
/// init-completion fence, current signed policy generation, and pinned trust.
/// No daemon state, private node key, environment trust, or caller key is used.
pub fn load_current_consumer_publication_policy(
    app_root: &Path,
    catalog_namespace: &str,
) -> anyhow::Result<ryeos_app::bundle_publication::consumer::CurrentConsumerPublicationPolicy> {
    let completion = crate::verify_init_completion(app_root)?
        .context("node has no verified initialization completion")?;
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load pinned consumer trust store")?;
    let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
    let generation = ryeos_node_runtime::node_policy::generation::load_policy_generation(
        app_root,
        &trust_store,
        &table,
    )
    .context("load current signed node-policy generation")?;
    if generation.digest() != completion.policy_generation_digest {
        bail!("consumer policy generation differs from verified init completion");
    }
    let snapshot = ryeos_node_runtime::node_policy::compile_generation(
        app_root,
        &table,
        &generation,
        &completion.node_fingerprint,
    )
    .context("compile verified consumer node-policy snapshot")?;
    ryeos_app::bundle_publication::consumer::CurrentConsumerPublicationPolicy::from_verified_snapshot(
        &snapshot,
        &trust_store,
        catalog_namespace,
        &completion.operator_fingerprint,
    )
}

/// The code of the refusal of an active-selection record the completion does
/// not pin.
pub const ACTIVE_SELECTION_UNPINNED: &str = "active_selection_unpinned";

/// Reconstruct the exact installed generation map through the active
/// selection's immutable CAS chain. Once a published selection exists, the
/// mutable registry is never treated as generation authority.
pub fn load_active_published_set(
    app_root: &Path,
    cas: &lillux::CasStore,
) -> anyhow::Result<
    Option<(
        ryeos_app::bundle_set_transaction::ActiveBundleSelection,
        NodeBundleSelection,
        ryeos_bundle_publication_contract::BundleSet,
    )>,
> {
    let Some(active) =
        ryeos_app::bundle_set_transaction::ActiveBundleSelectionStore::new(app_root).load()?
    else {
        return Ok(None);
    };
    // The record is read only as the node's verified completion pins it, so a
    // swapped file, or one with its catalog high-water lowered, is refused.
    let pinned = crate::init::pinned_active_selection_digest(app_root)?;
    if pinned.as_deref() != Some(active.digest()?.as_str()) {
        bail!(
            "{ACTIVE_SELECTION_UNPINNED}: the active bundle-selection record is not the one the \
             node's completion pins; with the node stopped, restore the record the last update \
             wrote, or re-run the update"
        );
    }
    let selection_value = ryeos_app::bundle_publication::PublicationObjectReader::get_object(
        cas,
        &active.selection_hash,
    )?
    .context("active bundle selection is absent from local CAS")?;
    let selection = NodeBundleSelection::from_current_value(&selection_value)?;
    let set_value = ryeos_app::bundle_publication::PublicationObjectReader::get_object(
        cas,
        &selection.bundle_set_hash,
    )?
    .context("active bundle set is absent from local CAS")?;
    let set = ryeos_bundle_publication_contract::BundleSet::from_current_value(&set_value)?;
    if set.substrate_protocol != selection.substrate_protocol {
        bail!("active selection and retained bundle set disagree on substrate protocol");
    }
    Ok(Some((active, selection, set)))
}

/// Retain the node's actual runtime CAS directory for this stopped-node
/// operation. Do not create a second, invisible CAS at `.ryeos/objects`, and do
/// not re-resolve mutable directory names between network import and proof.
pub fn open_stopped_bundle_cas(app_root: &Path) -> anyhow::Result<lillux::CasStore> {
    let app =
        lillux::PinnedDirectory::open(app_root)?.context("bundle update app root is absent")?;
    let ai = app
        .open_child_directory(std::ffi::OsStr::new(ryeos_engine::AI_DIR))?
        .context("bundle update requires an initialized .ryeos directory")?;
    let state = ai.open_or_create_child(std::ffi::OsStr::new("state"), 0o700)?;
    let objects = state.open_or_create_child(std::ffi::OsStr::new("objects"), 0o700)?;
    Ok(lillux::CasStore::from_pinned_root(objects))
}

pub fn installed_generation_map(
    active: Option<&ryeos_bundle_publication_contract::BundleSet>,
) -> BTreeMap<String, String> {
    active
        .into_iter()
        .flat_map(|set| set.entries.iter())
        .map(|entry| (entry.bundle_name.clone(), entry.generation_hash.clone()))
        .collect()
}

/// Read the key a stopped-node update is signed with, from the one explicit
/// regular file its holder names. Its grant is judged next, before anything
/// is signed.
pub fn load_offline_update_signing_key(
    key_path: &Path,
) -> anyhow::Result<lillux::crypto::Ed25519SigningKey> {
    require_explicit_private_key(key_path)?;
    let signer = ryeos_node_runtime::identity::NodeIdentity::load(key_path)
        .context("load explicit offline deployment-selection signer")?;
    Ok(signer.signing_key().clone())
}

/// Sign the exact local deployment decision with `judged`, the key whose
/// grant was judged for `node.bundle.replace` before this call. This is
/// separate from publisher authorization: only a key holding that grant can
/// select a published set for this node and policy generation.
pub fn prepare_offline_deployment_selection(
    judged: &crate::apply_authority::JudgedKey<'_>,
    coordinate: &ResolvedSetCoordinate,
    input: OfflineDeploymentSelectionInput,
) -> anyhow::Result<OfflineDeploymentSelection> {
    let signer =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(judged.key().clone())?;
    sign_deployment_selection(&signer, coordinate, input, None)
}

/// The selection and its authorization, signed by `signer`. `applied_update`
/// is the evidence a node-signed selection carries to name the request that
/// stands behind it; the operator's own carries none.
pub(crate) fn sign_deployment_selection(
    signer: &ryeos_node_runtime::identity::NodeIdentity,
    coordinate: &ResolvedSetCoordinate,
    input: OfflineDeploymentSelectionInput,
    applied_update: Option<serde_json::Value>,
) -> anyhow::Result<OfflineDeploymentSelection> {
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(signer);
    let selection = NodeBundleSelection {
        schema: NODE_BUNDLE_SELECTION_SCHEMA.to_owned(),
        kind: NODE_BUNDLE_SELECTION_KIND.to_owned(),
        target_node_or_app_root_identity: input.target_identity,
        substrate_image_digest: input.substrate_image_digest,
        substrate_protocol: input.substrate_protocol,
        bundle_set_hash: coordinate.set_hash.clone(),
        curated_set_attestation_hash: Some(coordinate.set_attestation_hash.clone()),
        bundle_publication_policy_section_digest: input.bundle_publication_policy_section_digest,
        node_policy_generation_digest: input.node_policy_generation_digest,
        expected_active_selection: input.expected_active_selection,
        migration_decision: MigrationDecision::None,
    };
    selection.validate()?;
    let selection_value = selection.to_value()?;
    let selection_hash =
        lillux::cas::sha256_hex(lillux::canonical_json(&selection_value)?.as_bytes());
    let catalog_rollback = serde_json::to_value(&input.catalog_rollback)?;
    let mut evidence = serde_json::json!({
        "catalog_publication_attestation_hash": coordinate.catalog_publication_attestation_hash,
        "catalog_publication_hash": coordinate.catalog_publication_hash,
        "catalog_publication_sequence": input.catalog_publication_sequence,
        "catalog_snapshot_hash": coordinate.catalog_snapshot_hash,
        "set_attestation_hash": coordinate.set_attestation_hash,
        "set_hash": coordinate.set_hash,
        // The signature over an allowed rollback is its durable record; the
        // transaction journal is consumed on commit.
        "catalog_rollback": catalog_rollback,
    });
    if let Some(applied) = applied_update {
        evidence[ryeos_app::bundle_publication::consumer::APPLIED_UPDATE_EVIDENCE_KEY] = applied;
    }
    let authorization = Attestation::unsigned(
        selection_hash.clone(),
        ryeos_app::bundle_publication::consumer::DEPLOYMENT_SELECTION_CLAIM.to_owned(),
        ryeos_app::bundle_publication::consumer::BUNDLE_DEPLOYMENT_POLICY.to_owned(),
        input.issued_at,
        None,
        evidence,
    )
    .sign(&signer)?;
    let authorization_value = serde_json::to_value(&authorization)?;
    let authorization_hash =
        lillux::cas::sha256_hex(lillux::canonical_json(&authorization_value)?.as_bytes());
    Ok(OfflineDeploymentSelection {
        selection,
        selection_hash,
        authorization,
        authorization_hash,
    })
}

/// Sign the deployment decision of an update the person asked for with a
/// signed request. The node signs it, and the evidence names the request and
/// its signer so a verifier can ask whether that request was applied.
pub fn prepare_request_signed_deployment_selection(
    node: &ryeos_node_runtime::identity::NodeIdentity,
    request_digest: &str,
    signer_fingerprint: &str,
    coordinate: &ResolvedSetCoordinate,
    input: OfflineDeploymentSelectionInput,
) -> anyhow::Result<OfflineDeploymentSelection> {
    sign_deployment_selection(
        node,
        coordinate,
        input,
        Some(serde_json::json!({
            "request_digest": request_digest,
            "signer_fingerprint": signer_fingerprint,
        })),
    )
}

pub trait StoppedBundleSetUpdateAuthority {
    /// Resolve/fetch/verify/admit while retaining only exact CAS identities.
    /// The key path is explicit so an implementation cannot silently borrow
    /// daemon or publisher signing custody.
    /// This offline coordinator polls in place; implementations need not
    /// provide a Send future or transfer thread-bound transaction authority.
    fn prepare(
        &self,
        app_root: &Path,
        request: &StoppedBundleSetUpdateRequest,
    ) -> impl std::future::Future<Output = anyhow::Result<PreparedStoppedBundleSetUpdate>>;

    /// Recheck the admitted immutable roots from the transaction journal at
    /// the last boundary before local mutation.
    fn admit_journal(
        &self,
        prepared: &PreparedStoppedBundleSetUpdate,
        journal: &ryeos_app::bundle_set_transaction::BundleSetJournal,
    ) -> anyhow::Result<()>;
}

pub async fn update_stopped_bundle_set(
    app_root: &Path,
    request: StoppedBundleSetUpdateRequest,
    authority: &impl StoppedBundleSetUpdateAuthority,
) -> anyhow::Result<StoppedBundleSetUpdateReport> {
    validate_request(&request)?;
    require_explicit_private_key(&request.operator_signing_key)?;
    let prepared = authority
        .prepare(app_root, &request)
        .await
        .context("prepare complete prospective bundle-set update")?;
    bind_requested_coordinate(&request.selection, &prepared.coordinate)?;
    require_permitted_catalog_rollback(&request, &prepared)?;
    if !prepared.plan.requires_stopped_node
        || prepared.plan.set_hash != prepared.coordinate.set_hash
        || prepared.plan.set_attestation_hash != prepared.coordinate.set_attestation_hash
        || prepared.apply.selection_hash.len() != 64
    {
        bail!("prepared update does not bind one exact stopped-node selection");
    }
    let selection_hash = prepared.apply.selection_hash.clone();
    let mut counts = ExactSetActionCounts::default();
    for entry in &prepared.plan.entries {
        use ryeos_app::bundle_publication::consumer::ExactSetAction;
        match entry.action {
            ExactSetAction::Add => counts.add += 1,
            ExactSetAction::Replace => counts.replace += 1,
            ExactSetAction::Remove => counts.remove += 1,
            ExactSetAction::Keep => counts.keep += 1,
        }
    }
    ryeos_node_apply(app_root, prepared.apply.clone(), |journal| {
        authority.admit_journal(&prepared, journal)
    })?;
    Ok(StoppedBundleSetUpdateReport {
        catalog_remote: request.catalog_remote,
        catalog_namespace: request.catalog_namespace,
        coordinate: coordinate_report(prepared.coordinate),
        catalog_publication_sequence: prepared.catalog_publication_sequence,
        catalog_rollback: prepared.apply.catalog_rollback,
        selection_hash,
        installed_set_digest: prepared.installed_set_digest,
        bundle_set: prepared.bundle_set,
        actions: counts,
    })
}

pub fn bind_requested_coordinate(
    requested: &BundleSetUpdateSelection,
    resolved: &ResolvedSetCoordinate,
) -> anyhow::Result<()> {
    match requested {
        BundleSetUpdateSelection::Channel {
            expected_catalog_publication_attestation_hash: Some(expected),
            ..
        } if expected != &resolved.catalog_publication_attestation_hash => {
            bail!("resolved catalog head differs from the caller's expected head")
        }
        BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash,
            catalog_publication_hash,
            catalog_snapshot_hash,
            set_attestation_hash,
            set_hash,
        } if catalog_publication_attestation_hash
            != &resolved.catalog_publication_attestation_hash
            || catalog_publication_hash != &resolved.catalog_publication_hash
            || catalog_snapshot_hash != &resolved.catalog_snapshot_hash
            || set_attestation_hash != &resolved.set_attestation_hash
            || set_hash != &resolved.set_hash =>
        {
            bail!("remote result differs from the caller's exact catalog coordinate")
        }
        _ => Ok(()),
    }
}

/// The consumer refuses an unpermitted rollback when it resolves the catalog;
/// the coordinator refuses one again before any local mutation. Every update
/// records its namespace's high-water, and a rollback must be the exact
/// coordinate the operator named with explicit permission.
fn require_permitted_catalog_rollback(
    request: &StoppedBundleSetUpdateRequest,
    prepared: &PreparedStoppedBundleSetUpdate,
) -> anyhow::Result<()> {
    let Some(high_water) = prepared
        .apply
        .new_catalog_high_water
        .get(&request.catalog_namespace)
    else {
        bail!("prepared update does not record the requested namespace's catalog high-water");
    };
    let Some(rollback) = &prepared.apply.catalog_rollback else {
        if high_water.sequence != prepared.catalog_publication_sequence
            || high_water.publication_attestation_hash
                != prepared.coordinate.catalog_publication_attestation_hash
        {
            bail!("prepared catalog high-water is not the selected publication");
        }
        return Ok(());
    };
    if !request.allow_catalog_rollback
        || !matches!(request.selection, BundleSetUpdateSelection::Exact { .. })
    {
        return Err(rollback.refusal().into());
    }
    if rollback.catalog_namespace != request.catalog_namespace
        || rollback.selected.sequence != prepared.catalog_publication_sequence
        || rollback.selected.publication_attestation_hash
            != prepared.coordinate.catalog_publication_attestation_hash
        || rollback.high_water != *high_water
    {
        bail!("prepared catalog rollback is not the selected exact coordinate");
    }
    Ok(())
}

fn ryeos_node_apply(
    app_root: &Path,
    request: StoppedBundleSetApplyRequest,
    admit: impl Fn(&ryeos_app::bundle_set_transaction::BundleSetJournal) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    crate::bundle_set_apply::apply_stopped_bundle_set(app_root, request, admit)
}

fn validate_request(request: &StoppedBundleSetUpdateRequest) -> anyhow::Result<()> {
    if request.schema != "ryeos.bundle-set-update-request.v1" {
        bail!("unsupported bundle-set update request schema");
    }
    if request.allow_catalog_rollback
        && !matches!(request.selection, BundleSetUpdateSelection::Exact { .. })
    {
        bail!("--allow-catalog-rollback applies only to an exact catalog coordinate");
    }
    for (label, value) in [
        ("catalog remote", request.catalog_remote.as_str()),
        ("catalog namespace", request.catalog_namespace.as_str()),
    ] {
        if value.is_empty() || value.len() > 128 || value.chars().any(char::is_whitespace) {
            bail!("{label} is empty, oversized, or contains whitespace");
        }
    }
    match &request.selection {
        BundleSetUpdateSelection::Channel {
            set_name,
            channel,
            expected_catalog_publication_attestation_hash,
        } => {
            if set_name.is_empty() || channel.is_empty() {
                bail!("channel selection requires an exact set name and channel");
            }
            if let Some(hash) = expected_catalog_publication_attestation_hash {
                require_hash("expected catalog head", hash)?;
            }
        }
        BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash,
            catalog_publication_hash,
            catalog_snapshot_hash,
            set_attestation_hash,
            set_hash,
        } => {
            for (label, hash) in [
                (
                    "catalog publication attestation",
                    catalog_publication_attestation_hash,
                ),
                ("catalog publication", catalog_publication_hash),
                ("catalog snapshot", catalog_snapshot_hash),
                ("set attestation", set_attestation_hash),
                ("set", set_hash),
            ] {
                require_hash(label, hash)?;
            }
        }
    }
    Ok(())
}

fn require_hash(label: &str, value: &str) -> anyhow::Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("{label} must be a lowercase SHA-256 digest");
    }
    Ok(())
}

fn require_explicit_private_key(path: &Path) -> anyhow::Result<()> {
    if !path.is_absolute() {
        bail!("operator signing key path must be absolute");
    }
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect explicit operator signing key {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("operator signing key must be a regular non-symlink file");
    }
    Ok(())
}

fn coordinate_report(value: ResolvedSetCoordinate) -> ResolvedSetCoordinateReport {
    ResolvedSetCoordinateReport {
        catalog_publication_attestation_hash: value.catalog_publication_attestation_hash,
        catalog_publication_hash: value.catalog_publication_hash,
        catalog_snapshot_hash: value.catalog_snapshot_hash,
        set_attestation_hash: value.set_attestation_hash,
        set_hash: value.set_hash,
    }
}

#[cfg(test)]
mod cas_tests {
    use super::*;

    #[test]
    fn bundle_import_uses_runtime_cas_and_retains_its_directory() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join(".ryeos")).unwrap();
        let cas = open_stopped_bundle_cas(temp.path()).unwrap();
        let runtime_cas = temp.path().join(".ryeos/state/objects");
        assert_eq!(cas.root(), runtime_cas);
        let retained = temp.path().join(".ryeos/state/retained-objects");
        std::fs::rename(&runtime_cas, &retained).unwrap();
        std::fs::create_dir(&runtime_cas).unwrap();
        let object = serde_json::json!({"test": "retained authority"});
        let stored = cas.put_object(&object).unwrap();
        assert_eq!(cas.get_object(&stored.hash).unwrap(), Some(object.clone()));
        assert_eq!(
            lillux::CasStore::new(retained)
                .get_object(&stored.hash)
                .unwrap(),
            Some(object)
        );
        assert!(
            lillux::CasStore::new(runtime_cas)
                .get_object(&stored.hash)
                .unwrap()
                .is_none()
        );
        assert!(!temp.path().join(".ryeos/objects").exists());
    }

    #[cfg(unix)]
    #[test]
    fn bundle_import_refuses_symlinked_runtime_state() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join(".ryeos")).unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join(".ryeos/state")).unwrap();
        assert!(open_stopped_bundle_cas(temp.path()).is_err());
        assert!(!outside.path().join("objects").exists());
    }
}

#[cfg(test)]
mod catalog_rollback_tests {
    use super::*;
    use ryeos_app::bundle_publication::consumer::{CatalogPosition, CatalogRollbackRefusal};

    fn hash(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    fn position(sequence: u64, byte: char) -> CatalogPosition {
        CatalogPosition {
            sequence,
            publication_attestation_hash: hash(byte),
        }
    }

    fn coordinate() -> ResolvedSetCoordinate {
        ResolvedSetCoordinate {
            catalog_publication_attestation_hash: hash('b'),
            catalog_publication_hash: hash('c'),
            catalog_snapshot_hash: hash('d'),
            set_attestation_hash: hash('e'),
            set_hash: hash('f'),
        }
    }

    fn rollback() -> CatalogRollback {
        CatalogRollback {
            catalog_namespace: "official".into(),
            high_water: position(5, 'a'),
            selected: position(3, 'b'),
        }
    }

    /// Returns a prepared update that selects sequence 3 below a high-water
    /// of 5. It never admits a journal: the coordinator must refuse first.
    struct RollbackAuthority;

    impl StoppedBundleSetUpdateAuthority for RollbackAuthority {
        async fn prepare(
            &self,
            _app_root: &Path,
            _request: &StoppedBundleSetUpdateRequest,
        ) -> anyhow::Result<PreparedStoppedBundleSetUpdate> {
            let high_water = BTreeMap::from([("official".to_owned(), position(5, 'a'))]);
            Ok(PreparedStoppedBundleSetUpdate {
                coordinate: coordinate(),
                catalog_publication_sequence: 3,
                plan: ExactSetPlan {
                    set_attestation_hash: hash('e'),
                    set_hash: hash('f'),
                    entries: Vec::new(),
                    requires_stopped_node: true,
                },
                apply: StoppedBundleSetApplyRequest {
                    transaction_id: hash('1'),
                    selection_hash: hash('2'),
                    expected_active_selection: Some(hash('3')),
                    old_completion_hash: hash('4'),
                    old_completion_bytes: Vec::new(),
                    new_completion_hash: hash('5'),
                    new_completion_bytes: Vec::new(),
                    old_installed_set_digest: hash('6'),
                    new_installed_set_digest: hash('7'),
                    old_catalog_high_water: high_water.clone(),
                    new_catalog_high_water: high_water,
                    catalog_rollback: Some(rollback()),
                    actions: Vec::new(),
                },
                installed_set_digest: hash('7'),
                bundle_set: hash('8'),
            })
        }

        fn admit_journal(
            &self,
            _prepared: &PreparedStoppedBundleSetUpdate,
            _journal: &ryeos_app::bundle_set_transaction::BundleSetJournal,
        ) -> anyhow::Result<()> {
            panic!("an unpermitted catalog rollback must be refused before any journal");
        }
    }

    fn request(
        key: &Path,
        selection: BundleSetUpdateSelection,
        allow_catalog_rollback: bool,
    ) -> StoppedBundleSetUpdateRequest {
        StoppedBundleSetUpdateRequest {
            schema: "ryeos.bundle-set-update-request.v1".into(),
            operation: StoppedBundleSetUpdateOperation::StoppedExactSetUpdate,
            catalog_remote: "origin".into(),
            catalog_namespace: "official".into(),
            selection,
            operator_signing_key: key.to_owned(),
            allow_catalog_rollback,
        }
    }

    fn exact() -> BundleSetUpdateSelection {
        let coordinate = coordinate();
        BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash: coordinate.catalog_publication_attestation_hash,
            catalog_publication_hash: coordinate.catalog_publication_hash,
            catalog_snapshot_hash: coordinate.catalog_snapshot_hash,
            set_attestation_hash: coordinate.set_attestation_hash,
            set_hash: coordinate.set_hash,
        }
    }

    fn channel() -> BundleSetUpdateSelection {
        BundleSetUpdateSelection::Channel {
            set_name: "standard".into(),
            channel: "stable".into(),
            expected_catalog_publication_attestation_hash: None,
        }
    }

    fn assert_rollback_refused(error: anyhow::Error) {
        let refusal = error
            .downcast_ref::<CatalogRollbackRefusal>()
            .unwrap_or_else(|| panic!("expected a typed catalog refusal, got {error:#}"));
        assert_eq!(refusal.code(), "catalog_rollback_refused");
        assert_eq!(refusal, &rollback().refusal());
    }

    #[tokio::test]
    async fn stopped_update_refuses_exact_rollback_without_explicit_allow() {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("operator.pem");
        std::fs::write(&key, b"unused").unwrap();
        let error = update_stopped_bundle_set(
            root.path(),
            request(&key, exact(), false),
            &RollbackAuthority,
        )
        .await
        .unwrap_err();
        assert_rollback_refused(error);
        assert!(!root.path().join(".ryeos").exists());
    }

    #[tokio::test]
    async fn stopped_update_refuses_rollback_from_a_channel() {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("operator.pem");
        std::fs::write(&key, b"unused").unwrap();
        let error = update_stopped_bundle_set(
            root.path(),
            request(&key, channel(), false),
            &RollbackAuthority,
        )
        .await
        .unwrap_err();
        assert_rollback_refused(error);
        assert!(!root.path().join(".ryeos").exists());
    }

    #[test]
    fn allow_catalog_rollback_applies_only_to_an_exact_coordinate() {
        let key = Path::new("/operator.pem");
        assert!(validate_request(&request(key, exact(), true)).is_ok());
        assert!(
            validate_request(&request(key, channel(), true))
                .unwrap_err()
                .to_string()
                .contains("exact catalog coordinate")
        );
    }

    #[test]
    fn allow_catalog_rollback_cannot_come_from_the_request_document() {
        let mut document = serde_json::json!({
            "schema": "ryeos.bundle-set-update-request.v1",
            "operation": "stopped_exact_set_update",
            "catalog_remote": "origin",
            "catalog_namespace": "official",
            "selection": {
                "mode": "exact",
                "catalog_publication_attestation_hash": hash('b'),
                "catalog_publication_hash": hash('c'),
                "catalog_snapshot_hash": hash('d'),
                "set_attestation_hash": hash('e'),
                "set_hash": hash('f'),
            },
            "operator_signing_key": "/operator.pem",
        });
        let parsed: StoppedBundleSetUpdateRequest =
            serde_json::from_value(document.clone()).unwrap();
        assert!(!parsed.allow_catalog_rollback);
        document["allow_catalog_rollback"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<StoppedBundleSetUpdateRequest>(document).is_err());
    }

    /// `text` without its `#[cfg(test)] mod name { ... }` blocks, so a file
    /// is judged by the code it ships, not by the tests that plant records.
    fn without_test_modules(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find("#[cfg(test)]") {
            out.push_str(&rest[..at]);
            let after = &rest[at + "#[cfg(test)]".len()..];
            let trimmed = after.trim_start();
            let Some(body) = trimmed.strip_prefix("mod ") else {
                out.push_str("#[cfg(test)]");
                rest = after;
                continue;
            };
            let Some(open) = body.find(['{', ';']) else {
                break;
            };
            if body.as_bytes()[open] == b';' {
                rest = &body[open + 1..];
                continue;
            }
            let mut depth = 0usize;
            let mut end = None;
            for (i, c) in body[open..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(open + i + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else {
                // Braces that never balance: nothing is dropped, so the rest
                // of the file is still scanned.
                out.push_str("#[cfg(test)]");
                out.push_str(after);
                return out;
            };
            rest = &body[end..];
        }
        out.push_str(rest);
        out
    }

    #[test]
    fn test_modules_are_not_the_code_a_file_ships() {
        let text = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() { active_selection_path(); }\n    mod inner { }\n}\nfn c() {}\n";
        let shipped = without_test_modules(text);
        assert!(shipped.contains("fn a()") && shipped.contains("fn c()"));
        assert!(!shipped.contains("active_selection_path"));
        // A test module declared out of line leaves the rest of the file alone.
        let out_of_line = "#[cfg(test)]\nmod tests;\nfn d() { active_selection_path(); }\n";
        assert!(without_test_modules(out_of_line).contains("active_selection_path"));
        // A test module whose braces never balance hides nothing after it.
        let unbalanced = "#[cfg(test)]\nmod tests {\n    const OPEN: &str = \"{\";\n}\nfn e() { active_selection_path(); }\n";
        assert!(without_test_modules(unbalanced).contains("active_selection_path"));
    }

    /// The active-selection record has one reader, the loader that checks the
    /// completion's pin, and one writer. No other source file touches it.
    #[test]
    fn only_the_loader_and_the_transaction_touch_the_active_selection_record() {
        fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|name| name != "target") {
                        walk(&path, found);
                    }
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    let text = without_test_modules(&text);
                    if text.contains("ActiveBundleSelectionStore")
                        || text.contains("active_selection_path")
                    {
                        found.push(path.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut found = Vec::new();
        walk(&crates, &mut found);
        let allowed = [
            "ryeos-app/src/bundle_set_transaction.rs",
            "ryeos-node/src/bundle_set_apply.rs",
            "ryeos-node/src/bundle_set_update.rs",
            "bin/daemon/src/test_support/respawn_retry.rs",
            "bin/daemon/tests/bundle_runtime/update_chain_e2e.rs",
        ];
        let stray: Vec<_> = found
            .iter()
            .filter(|path| !allowed.iter().any(|ok| path.contains(ok)))
            .collect();
        assert!(stray.is_empty(), "reads the active selection: {stray:?}");
    }

    /// The completion file is written by the init flow (a root), the chain
    /// publisher (every successor) and the transaction's rollback (the old
    /// bytes), and by test fixtures listed below. No other source file that names its path writes a file.
    #[test]
    fn nothing_else_writes_the_completion_file() {
        fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|name| name != "target") {
                        walk(&path, found);
                    }
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    if text.contains("init_completion_path")
                        && (text.contains("atomic_write") || text.contains("fs::write"))
                    {
                        found.push(path.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut found = Vec::new();
        walk(&crates, &mut found);
        let allowed = [
            "ryeos-app/src/bundle_set_transaction.rs",
            "ryeos-node/src/bundle_set_update.rs",
            "ryeos-node/src/init.rs",
            "ryeos-node/src/init/completion_chain.rs",
            "ryeos-node/src/bundle_set_update_outcome.rs",
            "ryeos-api/src/remote/bundle_set_update.rs",
            "ryeos-node-runtime/src/act_applier/tests.rs",
            // Test fixtures that plant a completion, a seal or a document
            // signed by a key, to read what the node does with it.
            "ryeos-node/src/init/bundle_judge_tests.rs",
            "ryeos-node/src/init/completion_seal_tests.rs",
            "ryeos-node/src/init/first_holder_top_up_tests.rs",
            "ryeos-node/src/init/genesis_init_tests.rs",
            "ryeos-node/src/init/start_kind_tests.rs",
        ];
        let stray: Vec<_> = found
            .iter()
            .filter(|path| !allowed.iter().any(|ok| path.contains(ok)))
            .collect();
        assert!(stray.is_empty(), "writes the completion file: {stray:?}");
    }
}
