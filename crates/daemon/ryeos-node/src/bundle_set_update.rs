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
use ryeos_app::bundle_publication::consumer;
use ryeos_app::bundle_publication::consumer::{
    CatalogRollback, ExactSetPlan, ResolvedSetCoordinate,
};
use ryeos_app::bundle_set_transaction::{
    BundleSetActionKind, InstalledBundleIdentity, PreparedBundleSetAction,
    StoppedBundleSetApplyRequest,
};
use ryeos_bundle_publication_contract::{
    BundleTarget, MigrationDecision, NODE_BUNDLE_SELECTION_KIND, NODE_BUNDLE_SELECTION_SCHEMA,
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
        None,
    )
}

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

/// Sign the exact local deployment decision. This is intentionally separate
/// from publisher authorization: only the explicitly supplied operator key
/// can authorize a published set for this node and policy generation.
pub fn prepare_offline_deployment_selection(
    deployment_signer: &DeploymentSigner<'_>,
    coordinate: &ResolvedSetCoordinate,
    input: OfflineDeploymentSelectionInput,
) -> anyhow::Result<OfflineDeploymentSelection> {
    let signer = deployment_signer.attestation_signer()?;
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
        authorizing_request: deployment_signer.authorizing_request()?,
    };
    selection.validate()?;
    let selection_value = selection.to_value()?;
    let selection_hash =
        lillux::cas::sha256_hex(lillux::canonical_json(&selection_value)?.as_bytes());
    let catalog_rollback = serde_json::to_value(&input.catalog_rollback)?;
    let authorization = Attestation::unsigned(
        selection_hash.clone(),
        ryeos_app::bundle_publication::consumer::DEPLOYMENT_SELECTION_CLAIM.to_owned(),
        ryeos_app::bundle_publication::consumer::BUNDLE_DEPLOYMENT_POLICY.to_owned(),
        input.issued_at,
        None,
        serde_json::json!({
            "catalog_publication_attestation_hash": coordinate.catalog_publication_attestation_hash,
            "catalog_publication_hash": coordinate.catalog_publication_hash,
            "catalog_publication_sequence": input.catalog_publication_sequence,
            "catalog_snapshot_hash": coordinate.catalog_snapshot_hash,
            "set_attestation_hash": coordinate.set_attestation_hash,
            "set_hash": coordinate.set_hash,
            // The operator's signature over an allowed rollback is its
            // durable record; the transaction journal is consumed on commit.
            "catalog_rollback": catalog_rollback,
        }),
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
        actions: counts,
    })
}

fn bind_requested_coordinate(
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
}

/// Who vouches for the deployment selection, its authorization and the init
/// completion. The seam is closed on purpose: no caller supplies a signer of
/// its own.
#[derive(Clone, Copy)]
pub enum DeploymentSigner<'a> {
    /// The explicit operator key the verb was given.
    Operator { key_path: &'a Path },
    /// The node key, under the operator-signed request being applied.
    NodeUnderRequest(NodeUnderRequest<'a>),
}

/// The node key vouching under one verified operator-signed request. It can be
/// built only inside this crate, by the offline apply from the request it is
/// applying; nothing outside constructs one.
#[derive(Clone, Copy)]
pub struct NodeUnderRequest<'a> {
    node: &'a ryeos_node_runtime::identity::NodeIdentity,
    operator_fingerprint: &'a str,
    request: &'a crate::offline_operation::contract::SignedRequest,
}

impl<'a> NodeUnderRequest<'a> {
    pub(crate) fn new(
        node: &'a ryeos_node_runtime::identity::NodeIdentity,
        operator_fingerprint: &'a str,
        request: &'a crate::offline_operation::contract::SignedRequest,
    ) -> Self {
        Self {
            node,
            operator_fingerprint,
            request,
        }
    }
}

impl DeploymentSigner<'_> {
    /// The signer of the deployment authorization attestation.
    fn attestation_signer(&self) -> anyhow::Result<ryeos_app::state_store::NodeIdentitySigner> {
        match self {
            Self::Operator { key_path } => {
                require_explicit_private_key(key_path)?;
                let identity = ryeos_node_runtime::identity::NodeIdentity::load(key_path)
                    .context("load explicit offline deployment-selection signer")?;
                Ok(ryeos_app::state_store::NodeIdentitySigner::from_identity(
                    &identity,
                ))
            }
            Self::NodeUnderRequest(under) => Ok(
                ryeos_app::state_store::NodeIdentitySigner::from_identity(under.node),
            ),
        }
    }

    /// The request digest the selection must name: present exactly when the
    /// node key, not the operator, signs.
    fn authorizing_request(&self) -> anyhow::Result<Option<String>> {
        match self {
            Self::Operator { .. } => Ok(None),
            Self::NodeUnderRequest(under) => Ok(Some(under.request.digest()?)),
        }
    }

    /// The signer of the prospective init completion.
    fn completion_signer(&self) -> anyhow::Result<crate::OfflineInitCompletionSigner> {
        match self {
            Self::Operator { key_path } => {
                let pem = lillux::read_regular_file_bounded_no_follow(key_path, 64 * 1024)?;
                crate::OfflineInitCompletionSigner::from_pkcs8_pem(std::str::from_utf8(&pem)?)
            }
            Self::NodeUnderRequest(under) => {
                Ok(crate::OfflineInitCompletionSigner::node_under_request(
                    under.node.signing_key().clone(),
                    under.operator_fingerprint.to_owned(),
                    under.request.clone(),
                ))
            }
        }
    }
}

/// Everything `prepare_from_cas` needs. It holds no network capability: the
/// closure is already in `cas`.
pub struct PrepareFromCas<'a> {
    pub app_root: &'a Path,
    pub catalog_namespace: &'a str,
    pub signer: DeploymentSigner<'a>,
    pub policy: &'a consumer::CurrentConsumerPublicationPolicy,
    pub completion: &'a crate::InitCompletionReport,
    pub substrate: &'a crate::SubstrateIdentity,
    /// The consumer's own build target, from the caller's `env!`; never
    /// request data.
    pub consumer_target: &'a str,
    pub cas: std::sync::Arc<lillux::CasStore>,
    pub resolution: consumer::CatalogResolution,
}

/// Verify the fetched set from the CAS, plan it, sign the deployment decision,
/// and prepare every action up to the stopped-node transaction request.
pub fn prepare_from_cas(
    inputs: PrepareFromCas<'_>,
) -> anyhow::Result<PreparedStoppedBundleSetUpdate> {
    let app_root = inputs.app_root;
    let cas = inputs.cas.clone();
    let resolution = inputs.resolution;
    let active = load_active_published_set(app_root, cas.as_ref())?;
    let old_catalog_high_water = active
        .as_ref()
        .map(|(value, _, _)| value.catalog_high_water.clone())
        .unwrap_or_default();
    let coordinate = resolution.coordinate;
    let mut new_catalog_high_water = old_catalog_high_water.clone();
    new_catalog_high_water.insert(
        inputs.catalog_namespace.to_owned(),
        resolution.admission.high_water,
    );
    let catalog_rollback = resolution.admission.rollback;
    let binding = ryeos_app::bundle_publication::ReleasePolicyBinding {
        catalog_namespace: inputs.catalog_namespace.to_owned(),
        bundle_publication_policy_section_digest: inputs
            .policy
            .release_proof_policy()
            .bundle_publication_policy_section_digest
            .clone(),
        trust_epoch: inputs.policy.release_proof_policy().trust_epoch,
    };
    // Each release input's ownership is resolved from the fetched CAS by
    // the hash the input commits to; no bundle-release install is needed.
    let proof = inputs.policy.fetched_cas_release_proof(cas.clone())?;
    let verified = consumer::verify_curated_set(
        &coordinate.set_attestation_hash,
        cas.as_ref(),
        inputs.policy,
        &proof,
        &proof,
        &binding,
    )?;
    admit_substrate_target(
        &verified.set().target,
        verified.set().substrate_protocol,
        inputs.substrate.protocol,
        inputs.consumer_target,
    )?;
    let live = live_identities(app_root)?;
    let installed = match active.as_ref() {
        Some((_, _, set)) => installed_generation_map(Some(set)),
        None => live
            .keys()
            .map(|name| {
                let selected = verified
                    .set()
                    .entries
                    .iter()
                    .find(|entry| entry.bundle_name == *name);
                let generation = if name == "core" {
                    selected
                        .map(|v| v.generation_hash.clone())
                        .unwrap_or_else(|| "0".repeat(64))
                } else {
                    "0".repeat(64)
                };
                (name.clone(), generation)
            })
            .collect(),
    };
    let plan = consumer::plan_exact_set(&verified, &installed)?;
    let expected_active = active
        .as_ref()
        .map(|(value, _, _)| value.selection_hash.clone());
    let offline = prepare_offline_deployment_selection(
        &inputs.signer,
        &coordinate,
        OfflineDeploymentSelectionInput {
            target_identity: inputs.completion.node_fingerprint.clone(),
            substrate_image_digest: inputs.substrate.image_digest.clone(),
            substrate_protocol: inputs.substrate.protocol,
            bundle_publication_policy_section_digest: binding
                .bundle_publication_policy_section_digest
                .clone(),
            node_policy_generation_digest: inputs.completion.policy_generation_digest.clone(),
            expected_active_selection: expected_active.clone(),
            catalog_publication_sequence: resolution.catalog_publication_sequence,
            catalog_rollback: catalog_rollback.clone(),
            issued_at: lillux::time::iso8601_now(),
        },
    )?;
    let selection_stored = cas.put_object(&offline.selection.to_value()?)?;
    let authorization_stored = cas.put_object(&serde_json::to_value(&offline.authorization)?)?;
    if selection_stored.hash != offline.selection_hash
        || authorization_stored.hash != offline.authorization_hash
    {
        bail!("offline deployment authority CAS identity mismatch");
    }
    consumer::admit_node_bundle_selection(
        &offline.authorization_hash,
        &verified,
        consumer::SelectionAdmissionContext {
            target_identity: &inputs.completion.node_fingerprint,
            substrate_image_digest: &inputs.substrate.image_digest,
            substrate_protocol: inputs.substrate.protocol,
            bundle_target: &verified.set().target,
            publication_policy_section_digest: &binding.bundle_publication_policy_section_digest,
            node_policy_generation_digest: &inputs.completion.policy_generation_digest,
            active_selection: expected_active.as_deref(),
        },
        cas.as_ref(),
        inputs.policy,
    )?;

    let transaction_id = lillux::sha256_hex(
        format!("{}:{}", offline.selection_hash, lillux::time::iso8601_now()).as_bytes(),
    );
    let prep_root =
        ryeos_app::bundle_set_transaction::prepared_sources_root(app_root, &transaction_id);
    std::fs::create_dir_all(&prep_root)?;
    let config =
        ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(app_root.to_owned()),
            ..Default::default()
        })?;
    let lane_trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
    let mut actions = Vec::new();
    let mut future = live.clone();
    for entry in &plan.entries {
        let old = live.get(&entry.bundle_name);
        let kind = match entry.action {
            consumer::ExactSetAction::Add => BundleSetActionKind::Add,
            consumer::ExactSetAction::Replace => BundleSetActionKind::Replace,
            consumer::ExactSetAction::Remove => BundleSetActionKind::Remove,
            consumer::ExactSetAction::Keep => BundleSetActionKind::Keep,
        };
        if entry.bundle_name == "core" && kind != BundleSetActionKind::Keep {
            bail!("core is substrate-owned and must remain an exact keep");
        }
        if entry.bundle_name == "core" {
            let generation = verified
                .generations()
                .get("core")
                .context("verified set omitted core generation")?
                .generation();
            let expected: ryeos_state::objects::ExternalContentManifestObject =
                serde_json::from_value(
                    cas.get_object(&generation.content_manifest_hash)?
                        .context("core content manifest is absent")?,
                )?;
            let live_core = app_root.join(ryeos_engine::AI_DIR).join("bundles/core");
            let actual = ryeos_app::bundle_publication::tree::inspect_bundle_tree(&live_core)?;
            if actual != expected {
                bail!("selected core generation differs from the pinned substrate tree");
            }
        }
        let mut new_tree_source = None;
        let mut new_registration_source = None;
        let mut new_tree_digest = old.map(|v| v.tree_digest.clone());
        let mut new_registration_digest = old.map(|v| v.registration_digest.clone());
        if matches!(
            kind,
            BundleSetActionKind::Add | BundleSetActionKind::Replace
        ) {
            ryeos_app::bundle_transaction::refuse_laned_replacement(
                app_root,
                &lane_trust,
                &entry.bundle_name,
            )?;
            let generation = verified
                .generations()
                .get(&entry.bundle_name)
                .context("verified set omitted selected generation")?
                .generation();
            let value = cas
                .get_object(&generation.content_manifest_hash)?
                .context("verified bundle manifest is absent")?;
            let manifest: ryeos_state::objects::ExternalContentManifestObject =
                serde_json::from_value(value)?;
            let tree = prep_root.join(format!("{}.tree", entry.bundle_name));
            ryeos_app::bundle_publication::tree::materialize_bundle_tree(&manifest, &cas, &tree)?;
            let registration_path = prep_root.join(format!("{}.yaml", entry.bundle_name));
            let live_target = app_root
                .join(ryeos_engine::AI_DIR)
                .join("bundles")
                .join(&entry.bundle_name);
            let bytes = ryeos_app::bundle_transaction::prepare_signed_bundle_registration(
                app_root,
                &lane_trust,
                &live_target,
                &config.node_signing_key_path,
            )?;
            lillux::atomic_write_private(&registration_path, &bytes)?;
            let identity = InstalledBundleIdentity {
                bundle_name: entry.bundle_name.clone(),
                tree_digest: ryeos_app::bundle_transaction::tree_digest(&tree)?,
                registration_digest: lillux::sha256_hex(&bytes),
            };
            new_tree_digest = Some(identity.tree_digest.clone());
            new_registration_digest = Some(identity.registration_digest.clone());
            future.insert(entry.bundle_name.clone(), identity);
            new_tree_source = Some(tree);
            new_registration_source = Some(registration_path);
        } else if kind == BundleSetActionKind::Remove {
            future.remove(&entry.bundle_name);
            new_tree_digest = None;
            new_registration_digest = None;
        }
        actions.push(PreparedBundleSetAction {
            bundle_name: entry.bundle_name.clone(),
            kind,
            old_tree_digest: old.map(|v| v.tree_digest.clone()),
            new_tree_digest,
            old_registration_digest: old.map(|v| v.registration_digest.clone()),
            new_registration_digest,
            new_tree_source,
            new_registration_source,
        });
    }
    let old_installed_set_digest =
        ryeos_app::bundle_set_transaction::installed_set_digest(live.values().cloned())?;
    if active
        .as_ref()
        .is_some_and(|(a, _, _)| a.installed_set_digest != old_installed_set_digest)
    {
        bail!("live installed set differs from active selection identity");
    }
    let new_installed_set_digest =
        ryeos_app::bundle_set_transaction::installed_set_digest(future.values().cloned())?;
    let signer = inputs.signer.completion_signer()?;
    let next_completion = crate::prepare_bundle_set_init_completion(
        app_root,
        &signer,
        inputs.completion.node_fingerprint.clone(),
        inputs.completion.vault_fingerprint.clone(),
        inputs.completion.policy_generation_digest.clone(),
        &actions,
    )?;
    let old_completion_bytes = lillux::read_regular_file_bounded_no_follow(
        &ryeos_app::bundle_set_transaction::init_completion_path(app_root),
        256 * 1024,
    )?;
    let apply = StoppedBundleSetApplyRequest {
        transaction_id,
        selection_hash: offline.selection_hash,
        expected_active_selection: expected_active,
        old_completion_hash: lillux::sha256_hex(&old_completion_bytes),
        old_completion_bytes,
        new_completion_hash: next_completion.document_hash,
        new_completion_bytes: next_completion.bytes,
        old_installed_set_digest,
        new_installed_set_digest: new_installed_set_digest.clone(),
        old_catalog_high_water,
        new_catalog_high_water,
        catalog_rollback,
        actions,
    };
    Ok(PreparedStoppedBundleSetUpdate {
        coordinate,
        catalog_publication_sequence: resolution.catalog_publication_sequence,
        plan,
        apply,
        installed_set_digest: new_installed_set_digest,
    })
}

fn admit_substrate_target(
    target: &BundleTarget,
    set_protocol: u32,
    substrate_protocol: u32,
    consumer_triple: &str,
) -> anyhow::Result<()> {
    if set_protocol == 0 || set_protocol != substrate_protocol {
        bail!("bundle set is incompatible with the pinned substrate protocol");
    }
    match target {
        BundleTarget::Portable => Ok(()),
        BundleTarget::Triple { triple } if triple == consumer_triple => Ok(()),
        BundleTarget::Triple { triple } => {
            bail!("bundle set target {triple} does not match consumer target {consumer_triple}")
        }
    }
}

pub fn live_identities(
    app_root: &Path,
) -> anyhow::Result<BTreeMap<String, InstalledBundleIdentity>> {
    let trees = app_root.join(ryeos_engine::AI_DIR).join("bundles");
    let registrations = app_root.join(ryeos_engine::AI_DIR).join("node/bundles");
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(&registrations)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|v| v.to_str()) != Some("yaml") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|v| v.to_str())
            .context("bundle registration name is not UTF-8")?
            .to_owned();
        let registration = lillux::read_regular_file_bounded_no_follow(&path, 256 * 1024)?;
        let tree = trees.join(&name);
        out.insert(
            name.clone(),
            InstalledBundleIdentity {
                bundle_name: name,
                tree_digest: ryeos_app::bundle_transaction::tree_digest(&tree)?,
                registration_digest: lillux::sha256_hex(&registration),
            },
        );
    }
    if out.is_empty() {
        bail!("initialized node has no bundle registrations");
    }
    Ok(out)
}

#[cfg(test)]
mod target_tests {
    use super::*;

    #[test]
    fn native_admission_requires_exact_arch_os_and_abi() {
        let host = "x86_64-unknown-linux-gnu";
        for triple in [
            host,
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
            "x86_64-apple-darwin",
        ] {
            let result = admit_substrate_target(
                &BundleTarget::Triple {
                    triple: triple.into(),
                },
                1,
                1,
                host,
            );
            assert_eq!(result.is_ok(), triple == host);
        }
    }

    #[test]
    fn portable_and_native_sets_still_require_the_pinned_nonzero_protocol() {
        let host = "x86_64-unknown-linux-gnu";
        for target in [
            BundleTarget::Portable,
            BundleTarget::Triple {
                triple: host.into(),
            },
        ] {
            assert!(admit_substrate_target(&target, 1, 1, host).is_ok());
            assert!(admit_substrate_target(&target, 2, 1, host).is_err());
            assert!(admit_substrate_target(&target, 0, 0, host).is_err());
        }
    }
}

/// Recheck the admitted immutable roots from the transaction journal at the
/// last boundary before local mutation.
pub fn admit_prepared_journal(
    prepared: &PreparedStoppedBundleSetUpdate,
    journal: &ryeos_app::bundle_set_transaction::BundleSetJournal,
) -> anyhow::Result<()> {
    if journal.selection_hash != prepared.apply.selection_hash
        || journal.new_installed_set_digest != prepared.installed_set_digest
        || journal.old_catalog_high_water != prepared.apply.old_catalog_high_water
        || journal.new_catalog_high_water != prepared.apply.new_catalog_high_water
        || journal.catalog_rollback != prepared.apply.catalog_rollback
        || journal.actions.len() != prepared.plan.entries.len()
    {
        bail!("transaction journal differs from admitted exact-set plan");
    }
    for (journal_action, admitted) in journal.actions.iter().zip(&prepared.apply.actions) {
        if journal_action.bundle_name != admitted.bundle_name
            || journal_action.kind != admitted.kind
            || journal_action.old_tree_digest != admitted.old_tree_digest
            || journal_action.new_tree_digest != admitted.new_tree_digest
            || journal_action.old_registration_digest != admitted.old_registration_digest
            || journal_action.new_registration_digest != admitted.new_registration_digest
        {
            bail!("transaction journal action differs from admitted prospective identity");
        }
    }
    Ok(())
}

#[cfg(test)]
mod node_signed_tests {
    use std::sync::Arc;

    use ryeos_app::bundle_publication::consumer::{
        NodeDeploymentIssuer, OperatorRequestEvidence, judge_deployment_attestation,
    };

    use super::*;
    use crate::offline_operation::bundle_set_update::{
        BundleSetUpdateArguments, CatalogRollback as RollbackMode, ExactCoordinate,
        InFlightEvidence, OPERATION_ID,
    };
    use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};

    fn h(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    fn coordinate() -> ResolvedSetCoordinate {
        ResolvedSetCoordinate {
            catalog_publication_attestation_hash: h('1'),
            catalog_publication_hash: h('2'),
            catalog_snapshot_hash: h('3'),
            set_attestation_hash: h('4'),
            set_hash: h('5'),
        }
    }

    fn input() -> OfflineDeploymentSelectionInput {
        OfflineDeploymentSelectionInput {
            target_identity: h('c'),
            substrate_image_digest: format!("sha256:{}", h('8')),
            substrate_protocol: 1,
            bundle_publication_policy_section_digest: h('a'),
            node_policy_generation_digest: h('b'),
            expected_active_selection: None,
            catalog_publication_sequence: 7,
            catalog_rollback: None,
            issued_at: "2026-12-08T00:00:00Z".to_owned(),
        }
    }

    fn request(operator: &lillux::crypto::SigningKey) -> SignedRequest {
        let arguments = BundleSetUpdateArguments {
            catalog_remote: "registry".to_owned(),
            catalog_namespace: "official".to_owned(),
            coordinate: ExactCoordinate {
                catalog_publication_attestation_hash: h('1'),
                catalog_publication_hash: h('2'),
                catalog_snapshot_hash: h('3'),
                set_attestation_hash: h('4'),
                set_hash: h('5'),
            },
            expected_bundle_set: h('6'),
            catalog_rollback: RollbackMode::Refused,
            staged_record: h('7'),
        };
        SignedRequest::sign(
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: h('c'),
                signer_fingerprint: lillux::crypto::fingerprint(&operator.verifying_key()),
                signer_grant_digest: None,
                signer_origin_site_id: None,
                operation: OPERATION_ID.to_owned(),
                arguments: serde_json::to_value(arguments).unwrap(),
                inputs: Default::default(),
                expected_result: Default::default(),
                precondition: Default::default(),
                issued_at: "2026-12-08T00:00:00Z".to_owned(),
                not_after: "2026-12-09T00:00:00Z".to_owned(),
            },
            operator,
        )
        .unwrap()
    }

    #[test]
    fn a_node_signed_selection_names_its_request_and_stands_only_on_that_request() {
        let operator = lillux::crypto::SigningKey::from_bytes(&[93; 32]);
        let operator_fingerprint = lillux::crypto::fingerprint(&operator.verifying_key());
        let node = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(
            lillux::crypto::SigningKey::from_bytes(&[94; 32]),
        )
        .unwrap();
        let request = request(&operator);
        let digest = request.digest().unwrap();
        let signer = DeploymentSigner::NodeUnderRequest(NodeUnderRequest::new(
            &node,
            &operator_fingerprint,
            &request,
        ));
        let offline =
            prepare_offline_deployment_selection(&signer, &coordinate(), input()).unwrap();
        assert_eq!(
            offline.selection.authorizing_request.as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            offline.authorization.issuer_fingerprint().unwrap(),
            node.fingerprint()
        );
        // It is accepted with the request behind it...
        let issuer = NodeDeploymentIssuer {
            fingerprint: node.fingerprint().to_owned(),
            key: node.signing_key().verifying_key(),
            evidence: Arc::new(OwnedEvidence {
                request: request.clone(),
                operator_fingerprint: operator_fingerprint.clone(),
                operator_key: operator.verifying_key(),
            }),
        };
        judge_deployment_attestation(
            &operator_fingerprint,
            &operator.verifying_key(),
            Some(&issuer),
            &offline.authorization,
            &offline.selection,
        )
        .unwrap();
        // ...and refused with no node issuer at all (authority is never the
        // node key alone).
        assert!(
            judge_deployment_attestation(
                &operator_fingerprint,
                &operator.verifying_key(),
                None,
                &offline.authorization,
                &offline.selection,
            )
            .is_err()
        );
    }

    #[test]
    fn an_operator_signed_selection_names_no_request() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("operator.pem");
        let identity = ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap();
        let signer = DeploymentSigner::Operator {
            key_path: &key_path,
        };
        let offline =
            prepare_offline_deployment_selection(&signer, &coordinate(), input()).unwrap();
        assert!(offline.selection.authorizing_request.is_none());
        assert_eq!(
            offline.authorization.issuer_fingerprint().unwrap(),
            identity.fingerprint()
        );
    }

    /// Evidence that owns the request, for a policy that outlives the call.
    struct OwnedEvidence {
        request: SignedRequest,
        operator_fingerprint: String,
        operator_key: lillux::crypto::VerifyingKey,
    }

    impl OperatorRequestEvidence for OwnedEvidence {
        fn confirm(
            &self,
            request_digest: &str,
            selection: &NodeBundleSelection,
        ) -> anyhow::Result<()> {
            InFlightEvidence {
                request: &self.request,
                operator_fingerprint: &self.operator_fingerprint,
                operator_key: &self.operator_key,
            }
            .confirm(request_digest, selection)
        }
    }
}
