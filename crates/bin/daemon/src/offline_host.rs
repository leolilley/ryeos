//! What the daemon supplies to signed offline operations applied at startup.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use ryeos_app::execution_history_reset::SchedulerHistoryResetParticipant;
use ryeos_node::offline_operation::{
    BundleReplace, ImageSeed, OfflineHost, RemotePin, StagedBundleApply,
};
use ryeos_node::provider_env::StartupProviderEnvironment;
use serde_json::Value;

use ryeosd::config::{Cli, Config, ConfigSources};

pub struct DaemonOfflineHost<'a> {
    image: Option<ImageSeed>,
    config_sources: ConfigSources,
    /// The provider environment this start took, when it could take one. A
    /// bundle replacement composes the node's configuration with it, as
    /// `run-service` does.
    provider_environment: Option<&'a StartupProviderEnvironment>,
}

impl<'a> DaemonOfflineHost<'a> {
    /// The image seed comes from the daemon's own command line, never from
    /// the process environment.
    pub fn from_cli(
        cli: &Cli,
        provider_environment: Option<&'a StartupProviderEnvironment>,
    ) -> Self {
        let image = match (&cli.image_seed_root, &cli.substrate_image_digest) {
            (Some(root), Some(digest)) => Some(ImageSeed {
                root: root.clone(),
                substrate_image_digest: digest.clone(),
            }),
            _ => None,
        };
        Self {
            image,
            config_sources: cli.to_sources(),
            provider_environment,
        }
    }
}

impl OfflineHost for DaemonOfflineHost<'_> {
    fn image_seed(&self) -> Option<ImageSeed> {
        self.image.clone()
    }

    fn applies_daemon_start_only(&self) -> bool {
        true
    }

    fn scheduler_history_participant(
        &self,
        app_root: &Path,
    ) -> Result<Option<Box<dyn SchedulerHistoryResetParticipant>>> {
        let selected = ryeos_api::scheduler_selection::scheduler_selected_for_app_root(
            app_root,
            cfg!(feature = "scheduling"),
        )?;
        #[cfg(feature = "scheduling")]
        {
            Ok(selected.then(|| {
                Box::new(ryeos_scheduler_service::SchedulerHistoryReset::new())
                    as Box<dyn SchedulerHistoryResetParticipant>
            }))
        }
        #[cfg(not(feature = "scheduling"))]
        {
            // A build without the scheduler already refused a composition
            // that selects it, so there is no participant to take part.
            let _ = selected;
            Ok(None)
        }
    }

    fn pin_remote(&self, request: RemotePin<'_>) -> Result<Value> {
        pin_remote(request)
    }

    fn prepare_bundle_set_update(
        &self,
        request: ryeos_node::offline_operation::host::BundleSetUpdatePrepare<'_>,
    ) -> Result<ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest> {
        ryeos_api::remote::bundle_set_update_start::prepare_bundle_set_update(request)
    }

    fn pin_registry(
        &self,
        request: ryeos_node::offline_operation::RegistryPinWrite<'_>,
    ) -> Result<Value> {
        ryeos_api::registry_pin::apply_registry_pin(request)
    }

    fn unpin_registry(
        &self,
        request: ryeos_node::offline_operation::RegistryUnpin<'_>,
    ) -> Result<Value> {
        ryeos_api::registry_pin::apply_registry_unpin(request)
    }

    fn replace_bundle(&self, request: BundleReplace<'_>) -> Result<Value> {
        request
            .state_lock
            .ensure_protects_app_root(request.app_root)?;
        let composed = self.compose(request.app_root, request.node)?;
        let lease = request.state_lock.retain();
        ryeos_api::handlers::bundle_install::replace_from_archive(
            request.name,
            request.archive,
            request.preserve_runtime_artifacts,
            &composed.authority(
                request.app_root,
                request.node,
                &lease,
                request.admission,
                request.signer,
            ),
        )
    }

    fn apply_staged_bundle(&self, request: StagedBundleApply<'_>) -> Result<Value> {
        request
            .state_lock
            .ensure_protects_app_root(request.app_root)?;
        let composed = self.compose(request.app_root, request.node)?;
        let lease = request.state_lock.retain();
        ryeos_api::handlers::bundle_install::install_staged(
            request.staged,
            request.evidence,
            request.replace,
            &composed.authority(
                request.app_root,
                request.node,
                &lease,
                request.admission,
                request.signer,
            ),
        )
    }
}

/// The node's configuration composed for a bundle install, with what an
/// install authority borrows from it.
struct ComposedForInstall {
    engine: Arc<ryeos_engine::engine::Engine>,
    isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    validator: Arc<ryeos_app::prospective_admission::ProspectiveNodeConfigValidator>,
}

impl ComposedForInstall {
    fn authority<'b>(
        &'b self,
        app_root: &'b Path,
        node: &'b ryeos_node_runtime::identity::NodeIdentity,
        lease: &'b ryeos_node_runtime::state_lock::StateLockLease,
        admission: ryeos_node::bundle_install::InstallAdmission<'b>,
        completion_signer: ryeos_node::apply_authority::DocumentSigner<'b>,
    ) -> ryeos_node::bundle_install::InstallAuthority<'b> {
        ryeos_node::bundle_install::InstallAuthority {
            app_root,
            node_signing_key: node.signing_key(),
            node_trust_store: &self.engine.node_trust_store,
            kinds: &self.engine.kinds,
            prospective_validator: &self.validator,
            isolation: Arc::clone(&self.isolation),
            state_lock: lease,
            // Nothing caches engines yet: the daemon has not started.
            generation_changed: &no_generation_change,
            admission,
            completion_signer,
        }
    }
}

fn no_generation_change(_: &str) {}

impl DaemonOfflineHost<'_> {
    /// The node's configuration composed exactly as `run-service` composes it
    /// for a stopped-node `bundle/install`, so a bundle is verified here as a
    /// local `bundle install` verifies it.
    fn compose(
        &self,
        app_root: &Path,
        node: &ryeos_node_runtime::identity::NodeIdentity,
    ) -> Result<ComposedForInstall> {
        let provider_environment = self
            .provider_environment
            .context("this start has no provider environment, which composing the node's configuration for a bundle install needs")?;
        let config = Config::load(&self.config_sources)?;
        if config.app_root != app_root {
            bail!(
                "the daemon's configuration names another app root than the one being applied to"
            );
        }
        let (engine, _, policy, isolation, _) =
            ryeosd::bootstrap::load_node_config_two_phase_standalone(&config, provider_environment)
                .context("compose the node's configuration to verify the bundle")?;
        let public_routes = Arc::new(
            policy
                .require::<ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy>()?
                .clone(),
        );
        let validator = crate::prospective_node_config_validator(
            Arc::new(ryeos_ui::UiState::new()),
            Arc::clone(&engine),
            public_routes,
            Arc::new(
                policy
                    .require::<ryeos_node_runtime::node_policy::sections::caller_roles::CallerRolesPolicy>()?
                    .clone(),
            ),
            node.fingerprint().to_string(),
        );
        Ok(ComposedForInstall {
            engine,
            isolation,
            validator,
        })
    }
}

/// Pin a remote from its descriptor in the node's own remotes file. Shared by
/// every host that links the remote configuration.
pub fn pin_remote(request: RemotePin<'_>) -> Result<Value> {
    request
        .state_lock
        .ensure_protects_app_root(request.app_root)?;
    let text = std::str::from_utf8(request.descriptor).context("the descriptor is not UTF-8")?;
    ryeos_api::remote::config::pin_remote(
        request.app_root,
        request.node.signing_key(),
        request.name,
        text,
        None,
    )
}
