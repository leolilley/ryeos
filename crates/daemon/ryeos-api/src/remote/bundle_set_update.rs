//! Concrete signed-remote composition for the stopped-node bundle-set update.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use ryeos_app::bundle_publication::consumer;
use ryeos_node::bundle_set_update::{
    BundleSetUpdateSelection, PreparedStoppedBundleSetUpdate, StoppedBundleSetUpdateAuthority,
    StoppedBundleSetUpdateReport, StoppedBundleSetUpdateRequest,
};

/// The build target of this consumer (the triple the build script names), for
/// the hosts that apply a staged update: the node's own crate reads no build
/// environment.
pub const CONSUMER_TARGET: &str = env!("RYEOS_CONSUMER_TARGET");

use super::{
    client::{
        NodeAdmittedObjectsClosureRequestOptions, ObjectsClosureRequestOptions, RemoteClient,
    },
    config,
};

/// Stage a submitted `node.bundle-set.update` request: fetch the exact set
/// through the pinned remote as this node, verify the coordinate against the
/// catalog high-water as of now, write the closure into the CAS, and write the
/// node-signed staged record (the collection root of that closure) under the
/// request's digest. Nothing is queued here; a failure leaves no record. Start
/// applies from this staging and re-verifies everything before any copy.
pub async fn stage_bundle_set_update(
    app_root: &Path,
    node: Arc<ryeos_node_runtime::identity::NodeIdentity>,
    signed: &ryeos_node::offline_operation::contract::SignedRequest,
) -> anyhow::Result<ryeos_node::offline_operation::bundle_set_stage::StagedUpdate> {
    use ryeos_node::offline_operation::bundle_set_stage::{
        STAGE_SCHEMA, StageBody, StagedUpdate, write_stage_at,
    };
    use ryeos_node::offline_operation::bundle_set_update::{
        BundleSetUpdateArguments, CatalogRollback as RollbackMode, OPERATION_ID,
    };
    anyhow::ensure!(
        signed.body.operation == OPERATION_ID,
        "only `{OPERATION_ID}` requests are staged"
    );
    let arguments: BundleSetUpdateArguments = serde_json::from_value(signed.body.arguments.clone())
        .context("the request's arguments are not a bundle-set update")?;
    arguments.validate()?;
    let request_digest = signed.digest()?;
    // Held across the fetch and the record write: until the record exists
    // nothing roots the closure, so the sweep refuses meanwhile.
    let _staging = crate::maintenance::StagingGuard::begin()?;
    let authority = RemoteAuthority::load_with(
        app_root,
        &arguments.catalog_remote,
        &arguments.catalog_namespace,
        node.clone(),
        false,
    )?;
    let cas = ryeos_node::bundle_set_update::open_stopped_bundle_cas(app_root)?;
    let active = ryeos_node::bundle_set_update::load_active_published_set(app_root, &cas)?;
    let high_water = active
        .as_ref()
        .map(|(value, _, _)| value.catalog_high_water.clone())
        .unwrap_or_default();
    let selection = BundleSetUpdateSelection::Exact {
        catalog_publication_attestation_hash: arguments
            .coordinate
            .catalog_publication_attestation_hash
            .clone(),
        catalog_publication_hash: arguments.coordinate.catalog_publication_hash.clone(),
        catalog_snapshot_hash: arguments.coordinate.catalog_snapshot_hash.clone(),
        set_attestation_hash: arguments.coordinate.set_attestation_hash.clone(),
        set_hash: arguments.coordinate.set_hash.clone(),
    };
    let (_resolution, ids) = authority
        .fetch(
            &arguments.catalog_namespace,
            &selection,
            arguments.catalog_rollback == RollbackMode::Allowed,
            high_water.get(&arguments.catalog_namespace),
            &cas,
        )
        .await?;
    let staged = StagedUpdate::sign(
        StageBody {
            schema: STAGE_SCHEMA.to_owned(),
            node_fingerprint: node.fingerprint().to_owned(),
            request_digest,
            catalog_remote: arguments.catalog_remote,
            catalog_namespace: arguments.catalog_namespace,
            coordinate: arguments.coordinate,
            object_hashes: ids.objects,
            blob_hashes: ids.blobs,
            staged_at: lillux::time::iso8601_now(),
        },
        node.signing_key(),
    )?;
    write_stage_at(app_root, &staged)?;
    Ok(staged)
}

pub async fn update_stopped_bundle_set(
    app_root: &Path,
    request: StoppedBundleSetUpdateRequest,
) -> anyhow::Result<StoppedBundleSetUpdateReport> {
    let authority = RemoteAuthority::load(app_root, &request)?;
    ryeos_node::bundle_set_update::update_stopped_bundle_set(app_root, request, &authority).await
}

struct RemoteAuthority {
    app_root: PathBuf,
    remote: config::RemoteConfig,
    identity: Arc<ryeos_node_runtime::identity::NodeIdentity>,
    policy: consumer::CurrentConsumerPublicationPolicy,
    closure_options: NodeAdmittedObjectsClosureRequestOptions,
    completion: ryeos_node::InitCompletionReport,
    substrate: ryeos_node::SubstrateIdentity,
}

impl RemoteAuthority {
    fn load(app_root: &Path, request: &StoppedBundleSetUpdateRequest) -> anyhow::Result<Self> {
        let identity = Arc::new(ryeos_node_runtime::identity::NodeIdentity::load(
            &request.operator_signing_key,
        )?);
        Self::load_with(
            app_root,
            &request.catalog_remote,
            &request.catalog_namespace,
            identity,
            true,
        )
    }

    /// The authority for a remote and namespace under `identity`. The stopped
    /// verb's identity is the explicit operator key (`require_operator`); a
    /// running node staging a submitted update fetches as itself.
    fn load_with(
        app_root: &Path,
        catalog_remote: &str,
        catalog_namespace: &str,
        identity: Arc<ryeos_node_runtime::identity::NodeIdentity>,
        require_operator: bool,
    ) -> anyhow::Result<Self> {
        let completion = ryeos_node::verify_init_completion(app_root)?
            .context("node has no verified initialization completion")?;
        let substrate = ryeos_node::load_verified_substrate_identity(app_root)?;
        let remotes = config::load_remotes(app_root)?;
        let remote = config::get_remote(&remotes, catalog_remote)?;
        if require_operator && identity.fingerprint() != completion.operator_fingerprint {
            bail!("explicit update signer is not the init-completion operator");
        }
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)?;
        let table = ryeos_node_runtime::node_policy::NodePolicyTable::new();
        let generation = ryeos_node_runtime::node_policy::generation::load_policy_generation(
            app_root, &trust, &table,
        )?;
        let snapshot = ryeos_node_runtime::node_policy::compile_generation(
            app_root,
            &table,
            &generation,
            &completion.node_fingerprint,
        )?;
        let closure_policy = snapshot.require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()?;
        let closure_options = NodeAdmittedObjectsClosureRequestOptions::for_policy(
            closure_policy,
            ObjectsClosureRequestOptions::default(),
        )?;
        let policy =
            ryeos_node::load_current_consumer_publication_policy(app_root, catalog_namespace)?;
        Ok(Self {
            app_root: app_root.to_owned(),
            remote,
            identity,
            policy,
            closure_options,
            completion,
            substrate,
        })
    }

    /// Fetch the catalog closure and resolve it against `high_water`, the
    /// active selection's high-water for the requested namespace.
    async fn fetch(
        &self,
        catalog_namespace: &str,
        selection: &BundleSetUpdateSelection,
        allow_catalog_rollback: bool,
        high_water: Option<&consumer::CatalogPosition>,
        cas: &lillux::CasStore,
    ) -> anyhow::Result<(consumer::CatalogResolution, ClosureIds)> {
        let client = RemoteClient::new(
            self.remote.outbound_url()?,
            &self.remote.principal_id,
            self.identity.clone(),
        );
        let root = match selection {
            BundleSetUpdateSelection::Channel {
                set_name, channel, ..
            } => {
                let value = client.execute_service_result(
                    "service:bundle-catalog/resolve", &BTreeMap::new(), None,
                    &serde_json::json!({"catalog_namespace":catalog_namespace,"set_name":set_name,"channel":channel}),
                    &ryeos_app::execution_policy::ExecutionPolicy::projectless(ryeos_app::execution_policy::ExecutionResponse::Wait), None).await?;
                value
                    .get("catalog_publication_attestation_hash")
                    .and_then(|v| v.as_str())
                    .context("catalog resolve omitted exact publication head")?
                    .to_owned()
            }
            BundleSetUpdateSelection::Exact {
                catalog_publication_attestation_hash,
                ..
            } => catalog_publication_attestation_hash.clone(),
        };
        let response = client
            .objects_closure_get(
                &crate::objects_read_scope::ReadRoot::CatalogPublication {
                    catalog_namespace: catalog_namespace.to_owned(),
                },
                std::slice::from_ref(&root),
                self.closure_options.clone(),
            )
            .await?;
        let mut ids = ClosureIds::default();
        for entry in response.entries {
            match entry.kind.as_str() {
                "object" => {
                    let value = entry.value.context("remote object entry omitted value")?;
                    let stored = cas.put_object(&value)?;
                    if stored.hash != entry.hash {
                        bail!("remote object content identity mismatch");
                    }
                    ids.objects.insert(entry.hash);
                }
                "blob" => {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(entry.data.context("remote blob entry omitted data")?)?;
                    let stored = cas.put_blob(&bytes)?;
                    if stored.hash != entry.hash {
                        bail!("remote blob content identity mismatch");
                    }
                    ids.blobs.insert(entry.hash);
                }
                _ => bail!("remote closure returned a non-materialized entry"),
            }
        }
        let resolution = match selection {
            BundleSetUpdateSelection::Channel {
                set_name, channel, ..
            } => consumer::resolve_set_channel(
                &root,
                catalog_namespace,
                set_name,
                channel,
                high_water,
                cas,
                &self.policy,
            ),
            BundleSetUpdateSelection::Exact {
                catalog_publication_attestation_hash,
                catalog_publication_hash,
                catalog_snapshot_hash,
                set_attestation_hash,
                set_hash,
            } => {
                let coordinate = consumer::ResolvedSetCoordinate {
                    catalog_publication_attestation_hash: catalog_publication_attestation_hash
                        .clone(),
                    catalog_publication_hash: catalog_publication_hash.clone(),
                    catalog_snapshot_hash: catalog_snapshot_hash.clone(),
                    set_attestation_hash: set_attestation_hash.clone(),
                    set_hash: set_hash.clone(),
                };
                consumer::verify_exact_coordinate(
                    &coordinate,
                    catalog_namespace,
                    high_water,
                    allow_catalog_rollback,
                    cas,
                    &self.policy,
                )
            }
        }?;
        Ok((resolution, ids))
    }
}

/// The CAS ids a fetched closure holds, for the staged record's roots.
#[derive(Debug, Default)]
struct ClosureIds {
    objects: std::collections::BTreeSet<String>,
    blobs: std::collections::BTreeSet<String>,
}

impl StoppedBundleSetUpdateAuthority for RemoteAuthority {
    async fn prepare(
        &self,
        app_root: &Path,
        request: &StoppedBundleSetUpdateRequest,
    ) -> anyhow::Result<PreparedStoppedBundleSetUpdate> {
        if app_root != self.app_root {
            bail!("update authority changed app root");
        }
        let cas = Arc::new(ryeos_node::bundle_set_update::open_stopped_bundle_cas(
            app_root,
        )?);
        let active =
            ryeos_node::bundle_set_update::load_active_published_set(app_root, cas.as_ref())?;
        let old_catalog_high_water = active
            .as_ref()
            .map(|(value, _, _)| value.catalog_high_water.clone())
            .unwrap_or_default();
        let (resolution, _ids) = self
            .fetch(
                &request.catalog_namespace,
                &request.selection,
                request.allow_catalog_rollback,
                old_catalog_high_water.get(&request.catalog_namespace),
                &cas,
            )
            .await?;
        ryeos_node::bundle_set_update::prepare_from_cas(
            ryeos_node::bundle_set_update::PrepareFromCas {
                app_root,
                catalog_namespace: &request.catalog_namespace,
                signer: ryeos_node::bundle_set_update::DeploymentSigner::Operator {
                    key_path: &request.operator_signing_key,
                },
                policy: &self.policy,
                completion: &self.completion,
                substrate: &self.substrate,
                consumer_target: CONSUMER_TARGET,
                cas,
                resolution,
            },
        )
    }

    fn admit_journal(
        &self,
        prepared: &PreparedStoppedBundleSetUpdate,
        journal: &ryeos_app::bundle_set_transaction::BundleSetJournal,
    ) -> anyhow::Result<()> {
        ryeos_node::bundle_set_update::admit_prepared_journal(prepared, journal)
    }
}
