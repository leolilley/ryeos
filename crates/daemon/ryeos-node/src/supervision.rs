//! Local host-service association, not worker admission or node policy.
//!
//! Administrator-owned service data selects the privileged executable/account/
//! delegation. Node-writable policy is only the daemon's admission ceiling and
//! must never be used to discover privileged launch instructions here.
//!
//! The app root remains account-owned, including beneath a writable home.
//! Association checks detect replacement; they do not make that namespace
//! immutable against its owner. Containing untrusted workers belongs to their
//! admitted filesystem/process/client authorities, not root-owning user homes.

use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::{PinnedDirectory, PinnedDirectoryLock};
use serde::{Deserialize, Serialize};

use crate::NodeConfig;

const DESCRIPTION: &str = "host.json";
const CONTROL: &str = "operator-intent";
const DESIRED: &str = "desired.json";
const UPGRADE: &str = "upgrade.json";
const LAUNCH_FAILURE: &str = "launch-failure.json";
const MAX_HOST_DOCUMENT_BYTES: u64 = 64 * 1024;
const MAX_HOST_LAUNCH_ERROR_BYTES: usize = 8 * 1024;
const HOST_SERVICE_BINDING_SCHEMA_VERSION: u32 = 3;
const HOST_LAUNCH_FAILURE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostServiceBinding {
    pub schema_version: u32,
    pub runtime: crate::host_runtime::HostRuntimeBinding,
    pub daemon_executable: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredState {
    Up,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradePhase {
    Installing,
    RestoreReady,
}

/// Host-local crash testimony. It grants no worker/session recovery authority.
/// Only the administrator may publish it; retries retain the original intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeIntent {
    pub schema_version: u32,
    pub binding_digest: String,
    pub desired: DesiredState,
    pub phase: UpgradePhase,
    pub expected_daemon_sha256: String,
    /// Only the native host integration decodes its captured boot disposition.
    pub native_state: serde_json::Value,
}

/// Root-owned testimony for a host-service attempt that failed before the
/// selected node account could exec the daemon. It is diagnostic and
/// correlational only; it grants no process, lifecycle, or recovery authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLaunchFailure {
    pub schema_version: u32,
    pub binding_digest: String,
    pub pid: u32,
    pub started_at: String,
    pub failed_at: String,
    pub error: String,
}

fn launch_failure_status(
    config: &NodeConfig,
    failure: HostLaunchFailure,
) -> crate::LifecycleStatus {
    crate::LifecycleStatus::Failed {
        metadata: crate::DaemonMetadata {
            pid: Some(failure.pid),
            bind: Some(config.bind.to_string()),
            uds_path: Some(config.uds_path.clone()),
            started_at: Some(failure.started_at.clone()),
            version: None,
            revision: None,
            build_date: None,
            app_root: config.app_root.clone(),
        },
        startup: crate::StartupSnapshot::failed_before_control(
            failure.started_at,
            failure.failed_at,
            failure.error,
        ),
    }
}

impl UpgradeIntent {
    fn require_association(&self, binding_digest: &str) -> Result<()> {
        if self.schema_version != 1
            || self.binding_digest != binding_digest
            || !lillux::valid_hash(&self.expected_daemon_sha256)
        {
            bail!("host upgrade belongs to a different association or package generation");
        }
        Ok(())
    }

    fn require_target(&self, binding_digest: &str, expected_daemon_sha256: &str) -> Result<()> {
        self.require_association(binding_digest)?;
        if self.expected_daemon_sha256 != expected_daemon_sha256
            || !lillux::valid_hash(expected_daemon_sha256)
        {
            bail!("host upgrade belongs to a different association or package generation");
        }
        Ok(())
    }

    fn retarget_restored_generation(
        &mut self,
        binding_digest: &str,
        expected_daemon_sha256: &str,
        installed_daemon_sha256: &str,
    ) -> Result<()> {
        self.require_association(binding_digest)?;
        if self.phase != UpgradePhase::RestoreReady
            || installed_daemon_sha256 != self.expected_daemon_sha256
            || !lillux::valid_hash(expected_daemon_sha256)
        {
            bail!("unfinished host upgrade cannot be superseded safely");
        }
        self.expected_daemon_sha256 = expected_daemon_sha256.to_owned();
        Ok(())
    }
}

pub struct InstalledService {
    pub binding: HostServiceBinding,
    directory: PinnedDirectory,
    app_root: PinnedDirectory,
    binding_digest: String,
    supervisor: Box<dyn lillux::HostServiceController>,
}

/// A deterministic local service filename, not a generated node identity.
/// The complete administrator-owned record must still prove the association.
fn service_name(app_root: &Path) -> Result<String> {
    if !app_root.is_absolute() {
        bail!("host service requires an exact absolute app root");
    }
    let mut normalized = PathBuf::new();
    for component in app_root.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str())
            }
            _ => bail!("host service app root is not canonical"),
        }
    }
    if normalized.as_os_str() != app_root.as_os_str() || app_root.parent().is_none() {
        bail!("host service app root must be a normalized non-root path");
    }
    Ok(format!(
        "ryeos-{}",
        lillux::sha256_hex(lillux::canonical_json(&serde_json::to_value(app_root)?)?.as_bytes())
    ))
}

/// Replace ordinary endpoint configuration while the exact node is stopped.
/// This is the unprivileged half of host setup: native service provisioning
/// remains a separate administrator operation and never parses this file.
pub fn configure_host_endpoints(
    app_root: &Path,
    bind: Option<SocketAddr>,
    uds_path: Option<PathBuf>,
) -> Result<NodeConfig> {
    if bind.is_none() && uds_path.is_none() {
        return NodeConfig::load_local(Some(app_root.to_path_buf()));
    }
    let _lifecycle = crate::LifecycleStartLock::try_acquire(app_root)?
        .context("another node lifecycle operation is active")?;
    if let Some(service) = InstalledService::discover_app_root(app_root)?
        && service.desired_state()? != DesiredState::Down
    {
        bail!("stop the supervised node before changing its configured endpoints");
    }
    configure_host_endpoints_while_locked(app_root, bind, uds_path, &_lifecycle)
}

/// Publish endpoint configuration while the caller retains the exact shared
/// lifecycle operation. The second state lock excludes both the daemon and
/// standalone state owners; neither lock substitutes for the other.
pub(crate) fn configure_host_endpoints_while_locked(
    app_root: &Path,
    bind: Option<SocketAddr>,
    uds_path: Option<PathBuf>,
    lifecycle: &crate::LifecycleStartLock,
) -> Result<NodeConfig> {
    lifecycle.ensure_protects_app_root(app_root)?;
    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire_with_timeout(
        &ryeos_node_runtime::state_lock::default_lock_path(app_root),
        lillux::time::Duration::from_secs(30),
    )
    .context("endpoint configuration requires a stopped node")?;
    let config =
        ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(app_root.to_path_buf()),
            bind,
            uds_path,
            force: true,
            ..Default::default()
        })
        .context("resolve replacement node endpoints")?;
    ryeos_node_runtime::config::replace_bootstrap_config(&config, &state_lock)?;
    Ok(NodeConfig::from_app_config(&config))
}

/// Administrator-only one-time host association. This consumes only explicit
/// host-maintenance inputs plus the public node identity; it intentionally
/// never loads account-owned node config or policy while privileged. The
/// selected service remains DOWN after publication.
pub fn provision_host_service(
    app_root: &Path,
    account: lillux::ControllerAccount,
    node_resources: lillux::ProcessScopeResourceLimits,
) -> Result<DesiredState> {
    lillux::require_administrator()?;
    node_resources.validate().map_err(anyhow::Error::msg)?;
    // The administrator boundary receives only the explicit app root. Retain
    // the same two locks as ordinary lifecycle/config mutation so a concurrent
    // start cannot select direct mode immediately before this association is
    // published. Root ownership is not a substitute for either node lock.
    let lifecycle = crate::LifecycleStartLock::try_acquire(app_root)?.context(
        "another node lifecycle operation is active; host setup requires a stopped node",
    )?;
    lifecycle.ensure_protects_app_root(app_root)?;
    // Provisioning temporarily acquires the same lifecycle lock as ordinary
    // start/stop. Hand the pinned lock directory back to the selected
    // controller before returning, otherwise this root-only setup would leave
    // the node unable to perform its normal unprivileged lifecycle.
    lifecycle.grant_controller(&account)?;
    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire_with_timeout(
        &ryeos_node_runtime::state_lock::default_lock_path(app_root),
        lillux::time::Duration::from_secs(5),
    )
    .context("host setup requires the selected node to be stopped")?;
    state_lock.ensure_protects_app_root(app_root)?;
    let association_name = service_name(app_root)?;
    account.validate().map_err(anyhow::Error::msg)?;
    let app_root = PinnedDirectory::open(app_root)?.context("host setup app root is absent")?;
    account.require_directory_owner(&app_root)?;
    let identity_path = Path::new(ryeos_engine::AI_DIR).join("node/identity/public-identity.json");
    let identity_file = app_root
        .open_pinned_regular_descendant(&identity_path, false)?
        .context("host setup requires an initialized node public identity")?;
    let observation = identity_file.observation()?;
    let identity: ryeos_node_runtime::identity::PublicIdentityDoc = serde_json::from_slice(
        &identity_file.read_stable_bounded(&observation, MAX_HOST_DOCUMENT_BYTES)?,
    )?;
    let node_fingerprint = identity.verified_fingerprint()?;

    let daemon_executable = std::env::current_exe().context("locate host setup daemon image")?;
    let daemon_parent = PinnedDirectory::open_owned_hierarchy(
        daemon_executable
            .parent()
            .context("host setup daemon image has no parent")?,
        0,
    )?
    .context("host setup daemon image directory is absent")?;
    let daemon = daemon_parent
        .open_pinned_regular(
            daemon_executable
                .file_name()
                .context("host setup daemon image has no filename")?,
            false,
        )?
        .context("host setup daemon image is absent")?;
    daemon.require_owner(0)?;
    daemon.require_executable()?;

    let process_scopes =
        lillux::ProcessScopeConfiguration::provision_host_delegation(&association_name)
            .map_err(anyhow::Error::msg)?;
    let binding = HostServiceBinding {
        schema_version: HOST_SERVICE_BINDING_SCHEMA_VERSION,
        runtime: crate::host_runtime::HostRuntimeBinding::capture(
            &app_root,
            node_fingerprint,
            account,
            node_resources,
            process_scopes,
        )?,
        daemon_executable: daemon.path().to_path_buf(),
    };
    let launch = expected_native_launch(&binding);
    lillux::provision_host_service(&association_name, &launch)?;
    let installation = lillux::discover_host_service(&association_name)?
        .context("published host service disappeared")?;
    publish_service_state(&installation.state_directory, &binding)?;
    InstalledService::from_installation(installation, app_root.path())?.desired_state()
}

/// Publish RyeOS's generic lifecycle state into the opaque state directory
/// returned by Lillux. The service manager never parses this record, and
/// RyeOS never names a native service-manager path.
fn publish_service_state(directory: &PinnedDirectory, binding: &HostServiceBinding) -> Result<()> {
    directory.require_owner(0)?;
    let expected = lillux::canonical_json(&serde_json::to_value(binding)?)?.into_bytes();
    let existing_description = directory.open_pinned_regular(OsStr::new(DESCRIPTION), false)?;
    let description_is_current = match &existing_description {
        Some(existing) => {
            existing.require_owner(0)?;
            let current =
                existing.read_stable_bounded(&existing.observation()?, MAX_HOST_DOCUMENT_BYTES)?;
            require_current_binding(&current, binding, &directory.path().join(DESCRIPTION))?;
            true
        }
        None => false,
    };

    let control = match directory.open_child_directory(OsStr::new(CONTROL))? {
        Some(control) => {
            binding.runtime.account.require_directory_owner(&control)?;
            control
        }
        None => {
            let control = directory.open_or_create_child(OsStr::new(CONTROL), 0o700)?;
            binding.runtime.account.grant_private_directory(&control)?;
            control
        }
    };
    match control.open_pinned_regular(OsStr::new(DESIRED), false)? {
        Some(existing) => {
            binding.runtime.account.grant_private_file(&existing)?;
            let _: DesiredState = serde_json::from_slice(
                &existing.read_stable_bounded(&existing.observation()?, 1024)?,
            )
            .context("existing host desired-state record is invalid")?;
        }
        None => {
            control.atomic_write_pinned_if_same(
                OsStr::new(DESIRED),
                None,
                &serde_json::to_vec(&DesiredState::Down)?,
                0o600,
                crate::NODE_TEMP_PURPOSE,
            )?;
            let desired = control
                .open_pinned_regular(OsStr::new(DESIRED), false)?
                .context("published host desired-state record disappeared")?;
            binding.runtime.account.grant_private_file(&desired)?;
        }
    }

    if !description_is_current {
        directory.atomic_write_pinned_if_same(
            OsStr::new(DESCRIPTION),
            None,
            &expected,
            0o644,
            crate::NODE_TEMP_PURPOSE,
        )?;
    }
    Ok(())
}

/// An existing host association is accepted only when it is byte-equal to the
/// canonical binding this setup would publish. Any other description, of any
/// schema, is refused and never rewritten.
fn require_current_binding(
    bytes: &[u8],
    expected: &HostServiceBinding,
    description_path: &Path,
) -> Result<()> {
    let canonical_expected = lillux::canonical_json(&serde_json::to_value(expected)?)?;
    if bytes != canonical_expected.as_bytes() {
        bail!(
            "existing host association {} is not the current binding for this node; \
             remove that host association state directory and re-run \
             `ryeos node host setup --confirm`",
            description_path.display()
        );
    }
    Ok(())
}

fn expected_native_launch(binding: &HostServiceBinding) -> lillux::HostServiceLaunch {
    lillux::HostServiceLaunch {
        schema_version: 1,
        executable: binding.daemon_executable.clone(),
        arguments: vec![
            "host-service".to_owned(),
            "--app-root".to_owned(),
            binding.runtime.app_root.to_string_lossy().into_owned(),
        ],
        // RyeOS bootstrap configuration is complete before host setup. The
        // node service therefore has no ambient HOME, PATH, XDG, or login-
        // session dependency. This remains explicit launch data at Lillux's
        // generic native-service boundary.
        environment: Default::default(),
        account: binding.runtime.account.clone(),
    }
}

fn read_document<T: for<'de> Deserialize<'de>>(
    directory: &PinnedDirectory,
    name: &str,
) -> Result<T> {
    let file = directory
        .open_pinned_regular(OsStr::new(name), false)?
        .with_context(|| format!("host service document {name} is absent"))?;
    let observation = file.observation()?;
    let bytes = file.read_stable_bounded(&observation, MAX_HOST_DOCUMENT_BYTES)?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid host service document {name}"))
}

/// Native service entry, not a workload-callable operation. Resolve only the
/// administrator-owned association before executing the existing Lillux
/// credential-drop boundary. Never call Config::load or initialize node state
/// in this privileged phase. The launch gate remains held through exec.
pub fn exec_host_service(app_root: &Path) -> Result<std::convert::Infallible> {
    let name = service_name(app_root)?;
    let installation = lillux::discover_host_service(&name)?
        .context("host service association is absent; refusing direct startup")?;
    let service = InstalledService::from_installation(installation, app_root)?;
    let started_at = lillux::time::iso8601_now();
    let _gate = service.gate()?;
    service.clear_launch_failure()?;
    let result = (|| {
        service.check_binding()?;
        let upgrade = service.upgrade_intent()?;
        require_launch_allowed(service.desired_state()?, upgrade.as_ref())?;
        let executable = service.installed_daemon()?;
        if let Some(intent) = upgrade
            && executable.digest_stable_exact(&executable.observation()?)?
                != intent.expected_daemon_sha256
        {
            bail!("service launch image differs from the restoring installation generation");
        }
        let root = service
            .binding
            .runtime
            .app_root
            .to_str()
            .context("host app root cannot be represented in daemon arguments")?;
        service
            .binding
            .runtime
            .process_scopes
            .exec_controller(
                &service.binding.runtime.account,
                service.binding.runtime.node_resources,
                &executable,
                &["--app-root".to_owned(), root.to_owned()],
                &service.app_root,
                &[],
            )
            .map_err(anyhow::Error::msg)
    })();
    match result {
        Ok(never) => match never {},
        Err(error) => {
            service
                .record_launch_failure(&started_at, &format!("{error:#}"))
                .context("record failed host-service launch")?;
            Err(error)
        }
    }
}

/// Native associations RyeOS host setup names `ryeos-<digest>`.
const HOST_SERVICE_PREFIX: &str = "ryeos-";

/// One native host-service association named like a RyeOS node service, read
/// from its recorded launch only. Nothing here loads node configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeHostService {
    pub name: String,
    /// The app root the recorded launch serves, when it is a RyeOS node
    /// host-service launch for exactly this association name.
    pub app_root: Option<PathBuf>,
    /// Whether the native service manager is set to supervise it.
    pub activated: bool,
    /// Why this association is not a RyeOS node service, when it is not.
    pub problem: Option<String>,
    /// What is wrong with the association's log directory, when it is
    /// absent or not exactly as host setup creates it.
    pub log_problem: Option<String>,
    launch: Option<lillux::HostServiceLaunch>,
}

impl NodeHostService {
    /// Classify one native association by its recorded launch.
    pub fn from_association(association: lillux::HostServiceAssociation) -> Self {
        let lillux::HostServiceAssociation {
            name,
            launch,
            activated,
            log_directory,
        } = association;
        let log_problem = log_directory.err();
        let classified = launch.map_err(anyhow::Error::msg).and_then(|launch| {
            let app_root = recorded_app_root(&name, &launch)?;
            Ok((app_root, launch))
        });
        match classified {
            Ok((app_root, launch)) => Self {
                name,
                app_root: Some(app_root),
                activated,
                problem: None,
                log_problem,
                launch: Some(launch),
            },
            Err(error) => Self {
                name,
                app_root: None,
                activated,
                problem: Some(format!("{error:#}")),
                log_problem,
                launch: None,
            },
        }
    }

    /// The recorded app root no longer exists. Any other observation,
    /// including an unreadable path, keeps the association.
    pub fn orphaned(&self) -> bool {
        self.app_root.as_deref().is_some_and(|root| {
            matches!(
                std::fs::symlink_metadata(root),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        })
    }

    fn retirable_launch(&self) -> Result<&lillux::HostServiceLaunch> {
        match (&self.launch, &self.problem) {
            (Some(launch), None) => Ok(launch),
            (_, Some(problem)) => bail!(
                "host service {} is not a RyeOS node service; refusing to retire it: {problem}",
                self.name
            ),
            (None, None) => bail!("host service {} has no recorded launch", self.name),
        }
    }
}

/// A RyeOS node service records exactly `host-service --app-root <root>`,
/// and its name is the digest of that root.
fn recorded_app_root(name: &str, launch: &lillux::HostServiceLaunch) -> Result<PathBuf> {
    let [verb, flag, root] = launch.arguments.as_slice() else {
        bail!("recorded launch is not a RyeOS node host-service launch");
    };
    if verb != "host-service" || flag != "--app-root" {
        bail!("recorded launch is not a RyeOS node host-service launch");
    }
    let root = PathBuf::from(root);
    if service_name(&root)? != name {
        bail!(
            "recorded app root {} does not belong to association {name}",
            root.display()
        );
    }
    Ok(root)
}

/// Every native association named like a RyeOS node service. `None` means
/// this host has no native service directory readable by the caller.
pub fn host_services() -> Result<Option<Vec<NodeHostService>>> {
    Ok(
        lillux::list_host_services(HOST_SERVICE_PREFIX)?.map(|associations| {
            associations
                .into_iter()
                .map(NodeHostService::from_association)
                .collect()
        }),
    )
}

/// RyeOS node services whose recorded app root no longer exists.
pub fn orphaned_host_services() -> Result<Option<Vec<NodeHostService>>> {
    Ok(host_services()?.map(|services| {
        services
            .into_iter()
            .filter(NodeHostService::orphaned)
            .collect()
    }))
}

/// Exclusion held while a node's host service is retired. Empty when the app
/// root is gone: nothing can run from it.
struct RetirementExclusion {
    _lifecycle: Option<crate::LifecycleStartLock>,
    _state: Option<ryeos_node_runtime::state_lock::StateLock>,
}

/// Prove the node stopped without writing in its app root: take the existing
/// lifecycle lock and the existing daemon state lock, creating neither.
fn require_stopped_for_retirement(app_root: &Path) -> Result<RetirementExclusion> {
    match std::fs::symlink_metadata(app_root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RetirementExclusion {
                _lifecycle: None,
                _state: None,
            });
        }
        Err(error) => {
            return Err(error).with_context(|| format!("inspect app root {}", app_root.display()));
        }
        Ok(_) => {}
    }
    let lifecycle = crate::LifecycleStartLock::try_acquire_existing(app_root)
        .context("host retirement requires a stopped node")?;
    let state_path = ryeos_node_runtime::state_lock::default_lock_path(app_root);
    let state = match std::fs::symlink_metadata(&state_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        _ => Some(
            ryeos_node_runtime::state_lock::StateLock::acquire_existing_read_only(&state_path)
                .context("the node is running; stop it before retiring its host service")?,
        ),
    };
    Ok(RetirementExclusion {
        _lifecycle: lifecycle,
        _state: state,
    })
}

/// Administrator-only retirement of the host service associated with one app
/// root. The node must be stopped; nothing is written in the app root.
/// `Ok(false)` means no service is associated with it.
pub fn retire_host_service(app_root: &Path) -> Result<bool> {
    lillux::require_administrator()?;
    let name = service_name(app_root)?;
    let services = host_services()?
        .context("this host has no readable native service directory; nothing to retire")?;
    let Some(service) = services.into_iter().find(|service| service.name == name) else {
        return Ok(false);
    };
    let launch = service.retirable_launch()?;
    let _exclusion = require_stopped_for_retirement(app_root)?;
    lillux::retire_host_service(&name, launch)
}

/// Administrator-only sweep: retire every RyeOS node service whose recorded
/// app root no longer exists, re-checking each root just before retiring it.
/// Returns the associations retired.
pub fn retire_orphaned_host_services() -> Result<Vec<NodeHostService>> {
    lillux::require_administrator()?;
    let orphans = orphaned_host_services()?
        .context("this host has no readable native service directory; nothing to retire")?;
    let mut retired = Vec::new();
    for service in orphans {
        if !service.orphaned() {
            continue;
        }
        let launch = service.retirable_launch()?;
        lillux::retire_host_service(&service.name, launch).with_context(|| {
            format!(
                "retire orphaned host service {} ({} retired before it)",
                service.name,
                retired.len()
            )
        })?;
        retired.push(service);
    }
    Ok(retired)
}

impl InstalledService {
    /// Prove that this package transaction replaces the executable selected
    /// by the administrator-owned host association. Package installation and
    /// service selection are separate authorities: an installer for
    /// `/usr/bin/ryeosd` must not stop a service pinned to another prefix and
    /// then claim that service has received the staged generation.
    pub fn require_package_daemon_path(&self, expected: &Path) -> Result<()> {
        if !expected.is_absolute() || self.binding.daemon_executable != expected {
            bail!(
                "configured host daemon {} is not the package daemon {}",
                self.binding.daemon_executable.display(),
                expected.display()
            );
        }
        Ok(())
    }

    fn clear_launch_failure(&self) -> Result<()> {
        lillux::require_administrator()?;
        self.check_binding()?;
        if let Some(existing) = self
            .directory
            .open_pinned_regular(OsStr::new(LAUNCH_FAILURE), false)?
        {
            existing.require_owner(0)?;
            self.directory.remove_pinned_regular_if_same(&existing)?;
        }
        Ok(())
    }

    fn record_launch_failure(&self, started_at: &str, error: &str) -> Result<()> {
        lillux::require_administrator()?;
        self.check_binding()?;
        let mut end = error.len().min(MAX_HOST_LAUNCH_ERROR_BYTES);
        while !error.is_char_boundary(end) {
            end -= 1;
        }
        let failure = HostLaunchFailure {
            schema_version: HOST_LAUNCH_FAILURE_SCHEMA_VERSION,
            binding_digest: self.binding_digest.clone(),
            pid: std::process::id(),
            started_at: started_at.to_owned(),
            failed_at: lillux::time::iso8601_now(),
            error: error[..end].trim().to_owned(),
        };
        let existing = self
            .directory
            .open_pinned_regular(OsStr::new(LAUNCH_FAILURE), false)?;
        if let Some(file) = &existing {
            file.require_owner(0)?;
        }
        self.directory.atomic_write_pinned_if_same(
            OsStr::new(LAUNCH_FAILURE),
            existing.as_ref(),
            &serde_json::to_vec(&failure)?,
            0o644,
            crate::NODE_TEMP_PURPOSE,
        )
    }

    pub fn launch_failure(&self) -> Result<Option<HostLaunchFailure>> {
        let Some(file) = self
            .directory
            .open_pinned_regular(OsStr::new(LAUNCH_FAILURE), false)?
        else {
            return Ok(None);
        };
        file.require_owner(0)?;
        let failure: HostLaunchFailure = serde_json::from_slice(
            &file.read_stable_bounded(&file.observation()?, MAX_HOST_DOCUMENT_BYTES)?,
        )?;
        if failure.schema_version != HOST_LAUNCH_FAILURE_SCHEMA_VERSION
            || failure.binding_digest != self.binding_digest
            || failure.pid <= 1
            || failure.started_at.trim().is_empty()
            || failure.failed_at.trim().is_empty()
            || failure.error.trim().is_empty()
            || failure.error.len() > MAX_HOST_LAUNCH_ERROR_BYTES
        {
            bail!("host launch failure belongs to another association or contract epoch");
        }
        Ok(Some(failure))
    }

    pub fn launch_failure_status(
        &self,
        config: &NodeConfig,
    ) -> Result<Option<crate::LifecycleStatus>> {
        let Some(failure) = self.launch_failure()? else {
            return Ok(None);
        };
        Ok(Some(launch_failure_status(config, failure)))
    }

    /// Read bounded supervisor-owned pre-control failure testimony when the
    /// account-owned bootstrap config itself is unreadable. This supplies no
    /// endpoint, signal target, or direct-start fallback; it only lets status
    /// distinguish a recorded supervised launch failure from an unknown
    /// configuration failure.
    pub fn launch_failure_status_without_config(
        &self,
        app_root: &Path,
    ) -> Result<Option<crate::LifecycleStatus>> {
        let Some(failure) = self.launch_failure()? else {
            return Ok(None);
        };
        Ok(Some(crate::LifecycleStatus::Failed {
            metadata: crate::DaemonMetadata {
                pid: Some(failure.pid),
                bind: None,
                uds_path: None,
                started_at: Some(failure.started_at.clone()),
                version: None,
                revision: None,
                build_date: None,
                app_root: app_root.to_path_buf(),
            },
            startup: crate::StartupSnapshot::failed_before_control(
                failure.started_at,
                failure.failed_at,
                failure.error,
            ),
        }))
    }

    /// Unprivileged startup corroboration using the identity actually loaded
    /// by the daemon, not merely its public envelope inspected by the launcher.
    /// Call before recovery or readiness; the caller separately proves its
    /// existing StateLock still protects this exact app root.
    pub fn verify_loaded_node_identity(
        &self,
        identity: &ryeos_node_runtime::identity::NodeIdentity,
    ) -> Result<()> {
        self.binding.runtime.account.require_current_process()?;
        self.check_binding()?;
        self.binding.runtime.verify_loaded_node_identity(identity)
    }

    /// Open the opaque Lillux scope provider retained by this exact protected
    /// host association. The node policy supplies only semantic requirements;
    /// it never contains a native backend name or delegation path.
    pub fn open_process_scope_provider(
        &self,
    ) -> Result<std::sync::Arc<lillux::ProcessScopeProvider>> {
        self.check_binding()?;
        self.binding.runtime.open_process_scope_provider()
    }

    pub fn discover(config: &NodeConfig) -> Result<Option<Self>> {
        Self::discover_app_root(&config.app_root)
    }

    /// Host maintenance must locate the protected record without first loading
    /// account-owned daemon configuration in the administrator process.
    pub fn discover_app_root(app_root: &Path) -> Result<Option<Self>> {
        let name = service_name(app_root)?;
        let Some(installation) = lillux::discover_host_service(&name)? else {
            return Ok(None);
        };
        Self::from_installation(installation, app_root).map(Some)
    }

    fn from_installation(
        installation: lillux::HostServiceInstallation,
        expected_root: &Path,
    ) -> Result<Self> {
        let lillux::HostServiceInstallation {
            state_directory: directory,
            launch,
            controller: supervisor,
        } = installation;
        let description = directory
            .open_pinned_regular(OsStr::new(DESCRIPTION), false)?
            .context("configured service has no host association; refusing direct fallback")?;
        description.require_owner(0)?;
        let observation = description.observation()?;
        let raw = description.read_stable_bounded(&observation, MAX_HOST_DOCUMENT_BYTES)?;
        let binding: HostServiceBinding = serde_json::from_slice(&raw)?;
        if binding.schema_version != HOST_SERVICE_BINDING_SCHEMA_VERSION {
            bail!("host service has a wrong epoch or app root");
        }
        let app_root = binding.runtime.validate(expected_root)?;
        if launch != expected_native_launch(&binding) {
            bail!("native host service launch differs from its application association");
        }
        let binding_digest = lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(&binding)?)?.as_bytes(),
        );
        Ok(Self {
            binding,
            directory,
            app_root,
            binding_digest,
            supervisor,
        })
    }

    fn gate(&self) -> Result<PinnedDirectoryLock> {
        self.directory
            .lock_exclusive_with_timeout(lillux::time::Duration::from_secs(15))
    }

    fn check_binding(&self) -> Result<()> {
        self.directory.ensure_path_binding()?;
        self.app_root.ensure_path_binding()?;
        let file = self
            .directory
            .open_pinned_regular(OsStr::new(DESCRIPTION), false)?
            .context("host service association disappeared")?;
        file.require_owner(0)?;
        let current: HostServiceBinding = read_document(&self.directory, DESCRIPTION)?;
        let digest =
            lillux::sha256_hex(lillux::canonical_json(&serde_json::to_value(current)?)?.as_bytes());
        if digest != self.binding_digest {
            bail!("host service association changed during lifecycle operation");
        }
        Ok(())
    }

    fn control_directory(&self) -> Result<PinnedDirectory> {
        let directory = self
            .directory
            .open_child_directory(OsStr::new(CONTROL))?
            .context("configured service operator controls are missing")?;
        self.binding
            .runtime
            .account
            .require_directory_owner(&directory)?;
        Ok(directory)
    }

    pub fn desired_state(&self) -> Result<DesiredState> {
        read_document(&self.control_directory()?, DESIRED)
    }

    fn set_desired(&self, state: DesiredState) -> Result<()> {
        let directory = self.control_directory()?;
        let current = directory
            .open_pinned_regular(OsStr::new(DESIRED), false)?
            .context("configured service has no desired-state record")?;
        directory.atomic_write_pinned_if_same(
            OsStr::new(DESIRED),
            Some(&current),
            &serde_json::to_vec(&state)?,
            0o600,
            crate::NODE_TEMP_PURPOSE,
        )
    }

    fn upgrade_intent(&self) -> Result<Option<UpgradeIntent>> {
        let Some(file) = self
            .directory
            .open_pinned_regular(OsStr::new(UPGRADE), false)?
        else {
            return Ok(None);
        };
        file.require_owner(0)?;
        let observation = file.observation()?;
        let intent: UpgradeIntent = serde_json::from_slice(
            &file.read_stable_bounded(&observation, MAX_HOST_DOCUMENT_BYTES)?,
        )?;
        intent.require_target(&self.binding_digest, &intent.expected_daemon_sha256)?;
        Ok(Some(intent))
    }

    fn write_upgrade_intent(&self, intent: &UpgradeIntent) -> Result<()> {
        let existing = self
            .directory
            .open_pinned_regular(OsStr::new(UPGRADE), false)?;
        if let Some(file) = &existing {
            file.require_owner(0)?;
        }
        // Root-owned and readable by the operator: this is public recovery
        // testimony, never credential material. Only the administrator can
        // replace the containing entry. A mode-0600 journal would prevent the
        // unprivileged lifecycle caller from enforcing installation inhibition.
        self.directory.atomic_write_pinned_if_same(
            OsStr::new(UPGRADE),
            existing.as_ref(),
            &serde_json::to_vec(intent)?,
            0o644,
            crate::NODE_TEMP_PURPOSE,
        )
    }

    fn installed_daemon(&self) -> Result<lillux::PinnedRegularFile> {
        let executable = &self.binding.daemon_executable;
        let directory = PinnedDirectory::open_owned_hierarchy(
            executable
                .parent()
                .context("host daemon executable has no parent")?,
            0,
        )?
        .context("host daemon executable directory is absent")?;
        let file = directory
            .open_pinned_regular(
                executable
                    .file_name()
                    .context("host daemon executable has no filename")?,
                false,
            )?
            .context("host daemon executable is absent")?;
        file.require_owner(0)?;
        file.require_executable()?;
        Ok(file)
    }

    /// Administrator install boundary, called only after prospective package
    /// validation and BEFORE stopping the node. Filesystem ownership enforces
    /// journal publication privilege. Retrying never recaptures stopped state
    /// as the original intent or changes the package being installed.
    pub fn begin_upgrade(&self, expected_daemon_sha256: &str) -> Result<UpgradeIntent> {
        if !lillux::valid_hash(expected_daemon_sha256) {
            bail!("host upgrade requires an exact staged daemon digest");
        }
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        if let Some(mut intent) = self.upgrade_intent()? {
            intent.require_association(&self.binding_digest)?;
            if intent.expected_daemon_sha256 != expected_daemon_sha256 {
                // A generation that reached restore-ready but failed to launch
                // cannot finish its journal and must not permanently deadlock
                // package repair. Preserve the original boot disposition, and
                // accept a new exact generation only after proving that the
                // installed predecessor is still the journaled image and its
                // entire delegated process tree is empty. Do not require the
                // operator intent to remain `up`: the lifecycle deliberately
                // changes it to `down` after a terminal startup failure. The
                // root-owned journal retains the original disposition.
                let daemon = self.installed_daemon()?;
                let installed_daemon_sha256 = daemon.digest_stable_exact(&daemon.observation()?)?;
                self.binding
                    .runtime
                    .process_scopes
                    .require_controller_tree_empty(&self.binding.runtime.account)
                    .map_err(anyhow::Error::msg)?;
                intent.retarget_restored_generation(
                    &self.binding_digest,
                    expected_daemon_sha256,
                    &installed_daemon_sha256,
                )?;
            } else {
                intent.require_target(&self.binding_digest, expected_daemon_sha256)?;
            }
            // A safe retry re-establishes inhibition BEFORE it requests down
            // or replaces files, retaining the original boot disposition.
            if intent.phase == UpgradePhase::RestoreReady {
                intent.phase = UpgradePhase::Installing;
                self.write_upgrade_intent(&intent)?;
            }
            return Ok(intent);
        }
        let intent = UpgradeIntent {
            schema_version: 1,
            binding_digest: self.binding_digest.clone(),
            desired: self.desired_state()?,
            phase: UpgradePhase::Installing,
            expected_daemon_sha256: expected_daemon_sha256.to_owned(),
            native_state: self.supervisor.capture_upgrade_state()?,
        };
        self.write_upgrade_intent(&intent)?;
        Ok(intent)
    }

    /// Called after successful package/node validation. Restore native boot
    /// disposition while launch is still inhibited, then publish restore-ready.
    /// The installer must use the ordinary operator start/stop path to restore
    /// intent; do not replace an operator-owned record with a root-owned file.
    pub fn mark_upgrade_restore_ready(
        &self,
        expected_daemon_sha256: &str,
    ) -> Result<UpgradeIntent> {
        let _gate = self.gate()?;
        self.check_binding()?;
        let mut intent = self
            .upgrade_intent()?
            .context("no host installation to restore")?;
        intent.require_target(&self.binding_digest, expected_daemon_sha256)?;
        let daemon = self.installed_daemon()?;
        if daemon.digest_stable_exact(&daemon.observation()?)? != expected_daemon_sha256 {
            bail!("installed daemon does not match the staged host upgrade generation");
        }
        if intent.phase == UpgradePhase::Installing {
            self.supervisor
                .restore_upgrade_state(&intent.native_state)?;
            intent.phase = UpgradePhase::RestoreReady;
            self.write_upgrade_intent(&intent)?;
        }
        Ok(intent)
    }

    /// Required after stop and before package replacement. The durable
    /// installing phase continues excluding native restart after this short
    /// gate is released. No PID-name scan or fabricated worker settlement.
    pub fn require_upgrade_replacement_safe(&self, expected_daemon_sha256: &str) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        let intent = self
            .upgrade_intent()?
            .context("package replacement requires durable installation inhibition")?;
        intent.require_target(&self.binding_digest, expected_daemon_sha256)?;
        if intent.phase != UpgradePhase::Installing {
            bail!("package replacement is forbidden after restoration has begun");
        }
        self.binding
            .runtime
            .process_scopes
            .require_controller_tree_empty(&self.binding.runtime.account)
            .map_err(anyhow::Error::msg)
    }

    /// Retire installation inhibition only after observing the restored state.
    /// The caller cannot supply a success flag or a claimed running digest.
    /// Up requires the authenticated live image; Down requires a stopped node
    /// and an empty entire delegated tree. All failure paths retain the journal.
    pub fn finish_upgrade(&self, expected_daemon_sha256: &str) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        let intent = self
            .upgrade_intent()?
            .context("no host installation to finish")?;
        intent.require_target(&self.binding_digest, expected_daemon_sha256)?;
        if intent.phase != UpgradePhase::RestoreReady || self.desired_state()? != intent.desired {
            bail!("host installation has not restored its original desired state");
        }
        self.supervisor.check_available()?;
        let daemon = self.installed_daemon()?;
        let observation = daemon.observation()?;
        if daemon.digest_stable_exact(&observation)? != expected_daemon_sha256 {
            bail!("installed daemon changed before upgrade completion");
        }
        // The exact installed observer runs under the selected account. Never
        // read account-owned Config/init/metadata as root, and never accept an
        // operator-supplied completion flag in place of executing this observer.
        let executable = daemon.inherited_descriptor_authority()?;
        let root = self
            .binding
            .runtime
            .app_root
            .to_str()
            .context("host app root is not UTF-8")?;
        let result = lillux::exec::lib_run_as_account(
            lillux::SubprocessRequest {
                cmd: executable.path().to_string_lossy().into_owned(),
                argv0: Some("ryeosd".to_owned()),
                args: vec![
                    "host-upgrade".to_owned(),
                    "--app-root".to_owned(),
                    root.to_owned(),
                    "--expected-daemon-path".to_owned(),
                    self.binding
                        .daemon_executable
                        .to_string_lossy()
                        .into_owned(),
                    "--expected-daemon-sha256".to_owned(),
                    expected_daemon_sha256.to_owned(),
                    "observe".to_owned(),
                ],
                cwd: None,
                envs: vec![],
                stdin_data: None,
                timeout: 15.0,
                limits: Some(lillux::SubprocessLimits {
                    max_stdout_bytes: Some(1024),
                    max_stderr_bytes: Some(16 * 1024),
                    ..Default::default()
                }),
                inherited_fds: vec![executable],
                inherited_fd_mappings: vec![],
                supervised_status: None,
            },
            &self.binding.runtime.account,
        );
        if !result.success {
            bail!(
                "unprivileged host-upgrade observation failed: {}",
                result.stderr
            );
        }
        if intent.desired == DesiredState::Down {
            self.binding
                .runtime
                .process_scopes
                .require_controller_tree_empty(&self.binding.runtime.account)
                .map_err(anyhow::Error::msg)?;
        }
        self.check_binding()?;
        if self.desired_state()? != intent.desired {
            bail!("host desired state changed during upgrade observation");
        }
        let journal = self
            .directory
            .open_pinned_regular(OsStr::new(UPGRADE), false)?
            .context("host upgrade journal disappeared before completion")?;
        journal.require_owner(0)?;
        self.directory.remove_pinned_regular_if_same(&journal)
    }

    /// Read-only half of finish, executed by the fixed installed image under
    /// the node account while the administrator parent retains the launch gate.
    /// It must not acquire that gate again or mutate the protected journal.
    pub async fn observe_upgrade(&self, expected_daemon_sha256: &str) -> Result<()> {
        self.binding.runtime.account.require_current_process()?;
        let env = crate::LocalLifecycleEnv::load(Some(self.binding.runtime.app_root.clone()))?;
        self.check_binding()?;
        let intent = self
            .upgrade_intent()?
            .context("no host installation to observe")?;
        intent.require_target(&self.binding_digest, expected_daemon_sha256)?;
        if intent.phase != UpgradePhase::RestoreReady || self.desired_state()? != intent.desired {
            bail!("host installation has not restored its original desired state");
        }
        let daemon = self.installed_daemon()?;
        let observation = daemon.observation()?;
        if daemon.digest_stable_exact(&observation)? != expected_daemon_sha256 {
            bail!("installed daemon changed before upgrade observation");
        }
        match intent.desired {
            DesiredState::Up => {
                let target = crate::stop::pin_live_daemon(&env).await?;
                let status = crate::status::status(&env).await?;
                let crate::LifecycleStatus::Running { metadata, .. } = status else {
                    bail!("restored daemon has not reached lifecycle readiness");
                };
                if metadata.pid != Some(target.pid())
                    || target.executable_digest_exact(observation.size())? != expected_daemon_sha256
                {
                    bail!("running daemon is not the exact restored installation generation");
                }
            }
            DesiredState::Down => {
                if !matches!(
                    crate::status::status(&env).await?,
                    crate::LifecycleStatus::Stopped { .. }
                ) {
                    bail!("originally stopped host service is not conclusively stopped");
                }
            }
        }
        self.check_binding()
    }

    pub fn check_supervisor(&self) -> Result<()> {
        self.check_binding()?;
        self.supervisor.check_available()
    }

    pub fn check_start_allowed(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        require_launch_allowed(DesiredState::Up, self.upgrade_intent()?.as_ref())?;
        self.supervisor.check_available()
    }

    pub fn request_up(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        require_launch_allowed(DesiredState::Up, self.upgrade_intent()?.as_ref())?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Up)?;
        self.supervisor.request_up()
    }

    pub fn request_down(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.request_down()
    }

    /// Want the service down and wait until the supervisor reports its
    /// process gone. Down intent is recorded first, as for `request_down`.
    pub fn wait_down(&self, timeout: std::time::Duration) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.wait_down(timeout)
    }

    /// The supervisor ends its exact service process after a graceful stop
    /// could not. Durable down intent first, so nothing relaunches it.
    pub fn force_down(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.force_down()
    }

    /// Self-inhibition by the placed controller as it exits: record the
    /// service as wanted down and keep the supervisor from restarting it,
    /// without signalling the exiting controller.
    pub fn inhibit_restart(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.inhibit_restart()
    }
}

/// The service entry must check this under the same gate before scope
/// provisioning. A native up request cannot override installation inhibition;
/// desired state must never be inferred from daemon liveness.
fn require_launch_allowed(desired: DesiredState, upgrade: Option<&UpgradeIntent>) -> Result<()> {
    if desired != DesiredState::Up {
        bail!("host service desired state is down");
    }
    if let Some(intent) = upgrade
        && (intent.phase != UpgradePhase::RestoreReady || intent.desired != DesiredState::Up)
    {
        bail!("host service startup is inhibited by an unfinished installation");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_launch_failure_maps_to_bounded_pre_control_status() {
        let config = NodeConfig {
            app_root: PathBuf::from("/node"),
            bind: "127.0.0.1:7400".parse().unwrap(),
            uds_path: PathBuf::from("/runtime/node.sock"),
        };
        let status = launch_failure_status(
            &config,
            HostLaunchFailure {
                schema_version: HOST_LAUNCH_FAILURE_SCHEMA_VERSION,
                binding_digest: "a".repeat(64),
                pid: 42,
                started_at: "2026-09-10T00:00:00Z".to_owned(),
                failed_at: "2026-09-10T00:00:01Z".to_owned(),
                error: "credential drop failed".to_owned(),
            },
        );
        let crate::LifecycleStatus::Failed { metadata, startup } = status else {
            panic!("expected failed host launch status")
        };
        assert_eq!(metadata.pid, Some(42));
        assert_eq!(metadata.app_root, config.app_root);
        assert_eq!(startup.error.as_deref(), Some("credential drop failed"));
    }

    #[test]
    fn endpoint_replacement_uses_the_exact_stopped_node_state_authority() {
        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path().join("node");
        std::fs::create_dir_all(app_root.join(".ai/node")).unwrap();
        std::fs::create_dir_all(app_root.join(".ai/state")).unwrap();
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&app_root),
        )
        .unwrap();
        let initial =
            ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
                app_root: Some(app_root.clone()),
                uds_path: Some(tmp.path().join("first.sock")),
                ..Default::default()
            })
            .unwrap();
        ryeos_node_runtime::config::seed_bootstrap_config(&initial, &lock).unwrap();
        drop(lock);

        let lifecycle = crate::LifecycleStartLock::try_acquire(&app_root)
            .unwrap()
            .unwrap();
        let replacement_uds = tmp.path().join("second.sock");
        let replaced = configure_host_endpoints_while_locked(
            &app_root,
            Some("127.0.0.1:17400".parse().unwrap()),
            Some(replacement_uds),
            &lifecycle,
        )
        .unwrap();

        let persisted = NodeConfig::load_local(Some(app_root)).unwrap();
        assert_eq!(persisted.app_root, replaced.app_root);
        assert_eq!(persisted.bind, replaced.bind);
        assert_eq!(persisted.uds_path, replaced.uds_path);
    }

    #[test]
    fn endpoint_replacement_rejects_another_nodes_lifecycle_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let selected = tmp.path().join("selected");
        let other = tmp.path().join("other");
        for root in [&selected, &other] {
            std::fs::create_dir_all(root.join(ryeos_engine::AI_DIR).join("node")).unwrap();
            std::fs::create_dir_all(root.join(ryeos_engine::AI_DIR).join("state")).unwrap();
        }
        let other_lock = crate::LifecycleStartLock::try_acquire(&other)
            .unwrap()
            .unwrap();
        let error = configure_host_endpoints_while_locked(
            &selected,
            Some("127.0.0.1:17400".parse().unwrap()),
            Some(tmp.path().join("selected.sock")),
            &other_lock,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("another app root"));
        assert!(
            !selected
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("config.yaml")
                .exists()
        );
    }

    #[test]
    fn upgrade_retry_requires_exact_target_until_restored_generation_is_proven_stopped() {
        let binding = "a".repeat(64);
        let image = "b".repeat(64);
        let intent = UpgradeIntent {
            schema_version: 1,
            binding_digest: binding.clone(),
            desired: DesiredState::Up,
            phase: UpgradePhase::Installing,
            expected_daemon_sha256: image.clone(),
            native_state: serde_json::json!({"initially_down": false}),
        };
        let restored: UpgradeIntent =
            serde_json::from_slice(&serde_json::to_vec(&intent).unwrap()).unwrap();
        restored.require_target(&binding, &image).unwrap();
        assert_eq!(restored.desired, DesiredState::Up);
        assert!(restored.require_target(&"c".repeat(64), &image).is_err());
        assert!(restored.require_target(&binding, &"d".repeat(64)).is_err());
        assert!(restored.require_target(&binding, "").is_err());

        let replacement = "d".repeat(64);
        let mut installing = restored.clone();
        assert!(
            installing
                .retarget_restored_generation(&binding, &replacement, &image)
                .is_err()
        );
        let mut restored_ready = restored.clone();
        restored_ready.phase = UpgradePhase::RestoreReady;
        assert!(
            restored_ready
                .retarget_restored_generation(&binding, &replacement, &"e".repeat(64))
                .is_err()
        );
        restored_ready
            .retarget_restored_generation(&binding, &replacement, &image)
            .unwrap();
        assert_eq!(restored_ready.expected_daemon_sha256, replacement);
        assert_eq!(restored_ready.desired, DesiredState::Up);
        assert_eq!(restored_ready.native_state, intent.native_state);
        let mut missing = serde_json::to_value(&intent).unwrap();
        missing.as_object_mut().unwrap().remove("native_state");
        assert!(serde_json::from_value::<UpgradeIntent>(missing).is_err());
    }

    #[test]
    fn flat_schema_two_host_binding_is_refused() {
        let flat = serde_json::json!({
            "schema_version": 2,
            "app_root": "/node",
            "app_root_identity": {"filesystem": {"device": 1}, "inode": 2},
            "node_fingerprint": "a".repeat(64),
            "account": {"implementation": "unix", "uid": 1000, "gid": 1000},
            "daemon_executable": "/usr/bin/ryeosd",
            "process_scopes": {
                "version": 3,
                "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope"}
            }
        });
        assert!(serde_json::from_value::<HostServiceBinding>(flat).is_err());
    }

    fn current_host_binding() -> HostServiceBinding {
        serde_json::from_value(serde_json::json!({
            "schema_version": HOST_SERVICE_BINDING_SCHEMA_VERSION,
            "runtime": {
                "schema_version": crate::host_runtime::HOST_RUNTIME_BINDING_SCHEMA_VERSION,
                "app_root": "/node",
                "app_root_identity": {"filesystem": {"device": 1}, "inode": 2},
                "node_fingerprint": "a".repeat(64),
                "account": {"implementation": "unix", "uid": 1000, "gid": 1000},
                "node_resources": {"maximum_memory_bytes": 268435456, "maximum_processes": 64},
                "process_scopes": {
                    "version": 3,
                    "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope"}
                }
            },
            "daemon_executable": "/usr/bin/ryeosd"
        }))
        .unwrap()
    }

    #[test]
    fn confirmed_host_setup_accepts_only_the_exact_current_binding() {
        let current = current_host_binding();
        let path = Path::new("/state/host.json");
        let current_bytes =
            lillux::canonical_json(&serde_json::to_value(&current).unwrap()).unwrap();
        require_current_binding(current_bytes.as_bytes(), &current, path).unwrap();

        let mut other = serde_json::to_value(&current).unwrap();
        other["daemon_executable"] = serde_json::json!("/usr/bin/other");
        let bytes = lillux::canonical_json(&other).unwrap();
        let error = require_current_binding(bytes.as_bytes(), &current, path).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("ryeos node host setup --confirm")
        );
    }

    #[test]
    fn launch_gate_never_treats_native_up_or_daemon_absence_as_installation_authority() {
        assert!(require_launch_allowed(DesiredState::Up, None).is_ok());
        assert!(require_launch_allowed(DesiredState::Down, None).is_err());
        for phase in [UpgradePhase::Installing, UpgradePhase::RestoreReady] {
            for original in [DesiredState::Up, DesiredState::Down] {
                let intent = UpgradeIntent {
                    schema_version: 1,
                    binding_digest: "a".repeat(64),
                    desired: original,
                    phase,
                    expected_daemon_sha256: "b".repeat(64),
                    native_state: serde_json::json!({}),
                };
                for desired in [DesiredState::Up, DesiredState::Down] {
                    assert_eq!(
                        require_launch_allowed(desired, Some(&intent)).is_ok(),
                        phase == UpgradePhase::RestoreReady
                            && original == DesiredState::Up
                            && desired == DesiredState::Up
                    );
                }
            }
        }
    }

    fn node_launch(arguments: &[&str]) -> lillux::HostServiceLaunch {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "executable": "/usr/bin/ryeosd",
            "arguments": arguments,
            "environment": {},
            "account": {"implementation": "unix", "uid": 1000, "gid": 1000}
        }))
        .unwrap()
    }

    fn association(root: &Path) -> lillux::HostServiceAssociation {
        lillux::HostServiceAssociation {
            name: service_name(root).unwrap(),
            launch: Ok(node_launch(&[
                "host-service",
                "--app-root",
                root.to_str().unwrap(),
            ])),
            activated: true,
            log_directory: Ok(()),
        }
    }

    #[test]
    fn orphan_list_excludes_existing_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("live");
        std::fs::create_dir(&live).unwrap();
        let gone = tmp.path().join("gone");

        let live = NodeHostService::from_association(association(&live));
        assert_eq!(live.problem, None);
        assert!(!live.orphaned());
        let gone_service = NodeHostService::from_association(association(&gone));
        assert_eq!(gone_service.app_root.as_deref(), Some(gone.as_path()));
        assert!(gone_service.orphaned());
        assert!(gone_service.retirable_launch().is_ok());

        // A launch recorded under another association's name is not this
        // node's service, even when its root is gone.
        let mut renamed = association(&gone);
        renamed.name = service_name(Path::new("/elsewhere")).unwrap();
        let renamed = NodeHostService::from_association(renamed);
        assert!(renamed.problem.is_some());
        assert!(!renamed.orphaned());
        assert!(renamed.retirable_launch().is_err());

        // Not a RyeOS node host-service launch at all.
        let mut foreign = association(&gone);
        foreign.launch = Ok(node_launch(&["qualification", "--arg", "/gone"]));
        let foreign = NodeHostService::from_association(foreign);
        assert!(foreign.problem.is_some());
        assert!(!foreign.orphaned());

        // An unreadable launch record is reported, never retired.
        let mut unreadable = association(&gone);
        unreadable.launch = Err("host-service launch record is invalid".to_owned());
        let unreadable = NodeHostService::from_association(unreadable);
        assert!(unreadable.app_root.is_none());
        assert!(unreadable.problem.unwrap().contains("invalid"));
    }

    #[test]
    fn retire_requires_stopped_node() {
        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path().join("node");
        std::fs::create_dir_all(app_root.join(ryeos_engine::AI_DIR).join("state")).unwrap();

        // A root that is gone needs no exclusion.
        require_stopped_for_retirement(&tmp.path().join("gone")).unwrap();

        // A node that never ran: nothing to lock, and nothing is created.
        require_stopped_for_retirement(&app_root).unwrap();
        assert!(
            !ryeos_engine::roots::RuntimeRoot::new(app_root.clone())
                .daemon_lifecycle()
                .exists()
        );
        assert!(!ryeos_node_runtime::state_lock::default_lock_path(&app_root).exists());

        // An active lifecycle operation refuses.
        let lifecycle = crate::LifecycleStartLock::try_acquire(&app_root)
            .unwrap()
            .unwrap();
        let error = require_stopped_for_retirement(&app_root).err().unwrap();
        assert!(format!("{error:#}").contains("stopped node"), "{error:#}");
        drop(lifecycle);
        require_stopped_for_retirement(&app_root).unwrap();

        // A running daemon holds its state lock.
        let state = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&app_root),
        )
        .unwrap();
        let error = require_stopped_for_retirement(&app_root).err().unwrap();
        assert!(
            format!("{error:#}").contains("node is running"),
            "{error:#}"
        );
        drop(state);
        require_stopped_for_retirement(&app_root).unwrap();
    }

    #[test]
    fn association_filename_is_exact_and_not_a_caller_selected_service() {
        assert_eq!(
            service_name(Path::new("/a/node")).unwrap(),
            service_name(Path::new("/a/node")).unwrap()
        );
        assert_ne!(
            service_name(Path::new("/a/node")).unwrap(),
            service_name(Path::new("/b/node")).unwrap()
        );
        for invalid in ["relative", "/", "/a/../b", "/a/./b", "/a//b", "/a/b/"] {
            assert!(service_name(Path::new(invalid)).is_err(), "{invalid}");
        }
    }
}
