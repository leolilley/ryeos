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

use super::{
    client::{
        NodeAdmittedObjectsClosureRequestOptions, ObjectsClosureRequestOptions, RemoteClient,
    },
    config,
};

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
        let completion = ryeos_node::verify_init_completion(app_root)?
            .context("node has no verified initialization completion")?;
        let substrate = ryeos_node::load_verified_substrate_identity(app_root)?;
        let remotes = config::load_remotes(app_root)?;
        let remote = config::get_remote(&remotes, &request.catalog_remote)?;
        let identity = Arc::new(ryeos_node_runtime::identity::NodeIdentity::load(
            &request.operator_signing_key,
        )?);
        if identity.fingerprint() != completion.operator_fingerprint {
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
        let policy = ryeos_node::load_current_consumer_publication_policy(
            app_root,
            &request.catalog_namespace,
        )?;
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
        request: &StoppedBundleSetUpdateRequest,
        high_water: Option<&consumer::CatalogPosition>,
        cas: &lillux::CasStore,
    ) -> anyhow::Result<consumer::CatalogResolution> {
        let client = RemoteClient::new(
            self.remote.outbound_url()?,
            &self.remote.principal_id,
            self.identity.clone(),
        );
        let root = match &request.selection {
            BundleSetUpdateSelection::Channel {
                set_name, channel, ..
            } => {
                let value = client.execute_service_result(
                    "service:bundle-catalog/resolve", &BTreeMap::new(), None,
                    &serde_json::json!({"catalog_namespace":request.catalog_namespace,"set_name":set_name,"channel":channel}),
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
                    catalog_namespace: request.catalog_namespace.clone(),
                },
                std::slice::from_ref(&root),
                self.closure_options.clone(),
            )
            .await?;
        for entry in response.entries {
            match entry.kind.as_str() {
                "object" => {
                    let value = entry.value.context("remote object entry omitted value")?;
                    let stored = cas.put_object(&value)?;
                    if stored.hash != entry.hash {
                        bail!("remote object content identity mismatch");
                    }
                }
                "blob" => {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(entry.data.context("remote blob entry omitted data")?)?;
                    let stored = cas.put_blob(&bytes)?;
                    if stored.hash != entry.hash {
                        bail!("remote blob content identity mismatch");
                    }
                }
                _ => bail!("remote closure returned a non-materialized entry"),
            }
        }
        match &request.selection {
            BundleSetUpdateSelection::Channel {
                set_name, channel, ..
            } => consumer::resolve_set_channel(
                &root,
                &request.catalog_namespace,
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
                    &request.catalog_namespace,
                    high_water,
                    request.allow_catalog_rollback,
                    cas,
                    &self.policy,
                )
            }
        }
    }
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
        let resolution = self
            .fetch(
                request,
                old_catalog_high_water.get(&request.catalog_namespace),
                &cas,
            )
            .await?;
        ryeos_node::bundle_set_update::prepare_from_cas(
            ryeos_node::bundle_set_update::PrepareFromCas {
                app_root,
                request,
                signer: ryeos_node::bundle_set_update::DeploymentSigner::Operator {
                    key_path: &request.operator_signing_key,
                },
                policy: &self.policy,
                completion: &self.completion,
                substrate: &self.substrate,
                consumer_target: env!("RYEOS_CONSUMER_TARGET"),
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
}
