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
const HOST_SERVICE_BINDING_SCHEMA_VERSION: u32 = 6;
const HOST_LAUNCH_FAILURE_SCHEMA_VERSION: u32 = 1;
/// Suffix of the association that supervises a node's constrained bundle
/// publisher, appended to the node's own association name.
const PUBLISHER_SERVICE_SUFFIX: &str = "-publisher";
/// The registered bundle that carries the isolation adapter, and the adapter's
/// executable reference inside it.
const ISOLATION_ADAPTER_BUNDLE: &str = "core";
const ISOLATION_ADAPTER_REF: &str = "bin:ryeos-lillux-isolation-adapter";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostServiceBinding {
    pub schema_version: u32,
    pub runtime: crate::host_runtime::HostRuntimeBinding,
    pub daemon_executable: PathBuf,
    /// Memory kept for the daemon inside the node envelope: no job is given
    /// more than the envelope less this.
    pub controller_reserve_bytes: u64,
    /// The daemon's oom_score_adj, applied while its start is still
    /// privileged; the floor every job inherits.
    pub controller_oom_score_adj: i16,
    /// The node's constrained bundle publisher, declared by the local
    /// operator to host setup. Present exactly when a publisher association
    /// is supervised beside the node's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_publisher: Option<BundlePublisherDeclaration>,
    /// The publisher's own process-scope delegation. A controller leaf holds
    /// one controller, so the publisher never shares the node's delegation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_publisher_process_scopes: Option<lillux::ProcessScopeConfiguration>,
}

/// The constrained bundle publisher a node's operator declares to host setup.
/// It is launch data kept in the administrator-owned host association, never
/// in the app root. The publisher's CAS root is not declared: it is always the
/// node's own object store. Its executable is not declared either: it is
/// always `ryeos-bundle-publisher` beside the node's own administrator-owned
/// daemon image, so root can never be asked to supervise another program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundlePublisherDeclaration {
    /// The publisher's signing key: node-owned, mode 0600.
    pub key_file: PathBuf,
    /// The bearer the daemon shares with the publisher: node-owned, mode 0600.
    pub bearer_file: PathBuf,
    /// The prepared standalone publisher policy.
    pub policy_file: PathBuf,
    /// Installed bundle-release bundle root.
    pub bundle_release_root: PathBuf,
    /// Loopback address the publisher listens on and the daemon reaches.
    pub bind: SocketAddr,
}

impl BundlePublisherDeclaration {
    /// Every declared path with what it names.
    pub fn paths(&self) -> [(&'static str, &Path); 4] {
        [
            ("publisher key file", self.key_file.as_path()),
            ("publisher bearer file", self.bearer_file.as_path()),
            ("publisher policy file", self.policy_file.as_path()),
            (
                "publisher bundle-release root",
                self.bundle_release_root.as_path(),
            ),
        ]
    }

    /// Shape checks only: every path is absolute, normalized, UTF-8 and free
    /// of control characters and quotes, and the bind is loopback. Ownership
    /// and content are checked where each file is opened.
    pub fn validate(&self) -> Result<()> {
        for (what, path) in self.paths() {
            require_normalized_absolute(path, what)?;
            let Some(text) = path.to_str() else {
                bail!("{what} {} is not UTF-8", path.display());
            };
            if text
                .chars()
                .any(|character| character.is_control() || matches!(character, '"' | '\'' | '\\'))
            {
                bail!("{what} {text:?} contains a control character or a quote");
            }
        }
        if !self.bind.ip().is_loopback() {
            bail!(
                "bundle publisher bind {} is not a loopback address",
                self.bind
            );
        }
        Ok(())
    }
}

/// The one program a node's publisher association may run: this file name,
/// in the node's own administrator-owned daemon image directory.
pub const BUNDLE_PUBLISHER_EXECUTABLE_NAME: &str = "ryeos-bundle-publisher";

/// The publisher executable beside `executable`, opened without following
/// links through a fully administrator-owned directory hierarchy. The
/// returned descriptor is what runs; its path is never resolved again.
pub fn open_sibling_bundle_publisher(executable: &Path) -> Result<lillux::PinnedRegularFile> {
    let directory = executable
        .parent()
        .context("executable image has no parent directory")?;
    ryeos_app::bundle_publication::standalone_publisher::open_administrator_owned_executable(
        &directory.join(BUNDLE_PUBLISHER_EXECUTABLE_NAME),
    )
}

/// The publisher executable beside the binary running this process: each
/// binary that checks or launches the publisher looks beside itself.
pub fn open_own_sibling_bundle_publisher() -> Result<lillux::PinnedRegularFile> {
    let own = lillux::current_executable_path().map_err(anyhow::Error::msg)?;
    open_sibling_bundle_publisher(&own)
}

/// Which RyeOS service one native association supervises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostServiceKind {
    /// The node daemon: `host-service --app-root <root>`.
    Node,
    /// The node's constrained bundle publisher:
    /// `publisher-service --app-root <root>`.
    Publisher,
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
    publisher: Option<PublisherAssociation>,
}

/// The supervised publisher association beside a node's own. Its lifecycle
/// follows the node's desired state; it keeps no desired state of its own.
struct PublisherAssociation {
    directory: PinnedDirectory,
    supervisor: Box<dyn lillux::HostServiceController>,
}

/// An exact absolute, normalized, non-root path: no `.`, `..`, empty or
/// trailing components.
fn require_normalized_absolute(path: &Path, what: &str) -> Result<()> {
    if !path.is_absolute() {
        bail!("{what} must be an exact absolute path");
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                normalized.push(component.as_os_str())
            }
            _ => bail!("{what} is not canonical"),
        }
    }
    if normalized.as_os_str() != path.as_os_str() || path.parent().is_none() {
        bail!("{what} must be a normalized non-root path");
    }
    Ok(())
}

/// A deterministic local service filename, not a generated node identity.
/// The complete administrator-owned record must still prove the association.
fn service_name(app_root: &Path) -> Result<String> {
    require_normalized_absolute(app_root, "host service app root")?;
    Ok(format!(
        "ryeos-{}",
        lillux::sha256_hex(lillux::canonical_json(&serde_json::to_value(app_root)?)?.as_bytes())
    ))
}

/// The publisher association's name, derived from the node's.
fn publisher_service_name(node_service_name: &str) -> String {
    format!("{node_service_name}{PUBLISHER_SERVICE_SUFFIX}")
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
///
/// A declared bundle publisher is re-checked here for its administrator-side
/// facts only (shape, loopback bind, an administrator-owned executable
/// hierarchy); its key, bearer and policy are checked unprivileged by the
/// caller and by the daemon at each start. The node's association and the
/// publisher's are provisioned both or neither.
/// Refuse a host association written by an older daemon before its record is
/// parsed, so the operator is told the cure rather than a field error. A
/// binding of another schema is never read or converted.
/// The daemon's job ceiling and the host service's reserve come from one
/// administrator record; a binding where they differ was not written by setup.
fn require_one_reserve(binding: &HostServiceBinding) -> Result<()> {
    if binding.runtime.controller_reserve_bytes != Some(binding.controller_reserve_bytes) {
        bail!(
            "host_service_reserve_mismatch: the host service keeps {} bytes for the daemon \
             but its runtime binding carries {:?}",
            binding.controller_reserve_bytes,
            binding.runtime.controller_reserve_bytes
        );
    }
    Ok(())
}

fn require_current_binding_schema(raw: &[u8], app_root: &Path) -> Result<()> {
    let version = serde_json::from_slice::<serde_json::Value>(raw)?
        .get("schema_version")
        .and_then(serde_json::Value::as_u64);
    if version != Some(u64::from(HOST_SERVICE_BINDING_SCHEMA_VERSION)) {
        return Err(HostServiceBindingStale {
            found: version,
            app_root: app_root.to_path_buf(),
        }
        .into());
    }
    Ok(())
}

/// A host association written under another binding schema. It is never read
/// or converted; the cure is to retire it and set it up again.
#[derive(Debug)]
pub struct HostServiceBindingStale {
    /// The schema the association declares, if it declares one.
    pub found: Option<u64>,
    pub app_root: PathBuf,
}

impl HostServiceBindingStale {
    pub const CODE: &'static str = "host_service_binding_stale";
}

impl std::fmt::Display for HostServiceBindingStale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let app = self.app_root.display();
        write!(
            f,
            "{}: this node's host association has schema {} and this \
             daemon reads {HOST_SERVICE_BINDING_SCHEMA_VERSION}. Set it up again, in order: \
             (1) `ryeos stop --app-root {app}`; \
             (2) `ryeos node host retire --confirm --app-root {app}`; \
             (3) `ryeos node host setup --confirm --app-root {app} --node-memory-bytes <n> \
             --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`",
            Self::CODE,
            self.found
                .map_or_else(|| "none".to_owned(), |v| v.to_string())
        )
    }
}

impl std::error::Error for HostServiceBindingStale {}

pub fn provision_host_service(
    app_root: &Path,
    account: lillux::ControllerAccount,
    node_resources: lillux::NodeHostResources,
    bundle_publisher: Option<BundlePublisherDeclaration>,
) -> Result<DesiredState> {
    lillux::require_administrator()?;
    node_resources
        .validate()
        .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))?;
    if let Some(declaration) = &bundle_publisher {
        declaration.validate()?;
        // The only program root will supervise for a publisher is the one
        // beside this administrator daemon image.
        open_own_sibling_bundle_publisher()?;
    }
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

    let daemon_executable = lillux::current_executable_path()
        .map_err(anyhow::Error::msg)
        .context("locate host setup daemon image")?;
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
    let publisher_name = publisher_service_name(&association_name);
    let bundle_publisher_process_scopes = match &bundle_publisher {
        Some(_) => Some(
            lillux::ProcessScopeConfiguration::provision_host_delegation(&publisher_name)
                .map_err(anyhow::Error::msg)?,
        ),
        None => None,
    };
    let binding = HostServiceBinding {
        schema_version: HOST_SERVICE_BINDING_SCHEMA_VERSION,
        runtime: crate::host_runtime::HostRuntimeBinding::capture(
            &app_root,
            node_fingerprint,
            account,
            &node_resources,
            process_scopes,
        )?,
        daemon_executable: daemon.path().to_path_buf(),
        controller_reserve_bytes: node_resources.controller_reserve_bytes,
        controller_oom_score_adj: node_resources.controller_oom_score_adj,
        bundle_publisher,
        bundle_publisher_process_scopes,
    };
    let node_existed = lillux::discover_host_service(&association_name)?.is_some();
    let publisher_existed = lillux::discover_host_service(&publisher_name)?.is_some();
    let launch = expected_native_launch(&binding);
    lillux::provision_host_service(&association_name, &launch)?;
    let installation = lillux::discover_host_service(&association_name)?
        .context("published host service disappeared")?;
    publish_service_state(&installation.state_directory, &binding)?;
    // The publisher association matches the binding just published: present
    // with exactly its derived launch, or absent.
    let publisher = match &binding.bundle_publisher {
        Some(_) => {
            lillux::provision_host_service(&publisher_name, &expected_publisher_launch(&binding))
        }
        None => retire_recorded_association(&publisher_name),
    };
    if let Err(error) = publisher {
        // Both or neither: a node association this setup created is removed
        // again. One that existed before keeps its unchanged binding.
        if !node_existed
            && let Err(cleanup) = lillux::retire_host_service(&association_name, &launch)
        {
            return Err(error.context(format!(
                "bundle publisher host service setup failed, and the node host service \
                 {association_name} it created could not be removed: {cleanup:#}"
            )));
        }
        return Err(error.context("bundle publisher host service setup failed"));
    }
    // The userns grant follows the services and is removed with them if it
    // cannot be installed: the host keeps what it had before this setup.
    match install_userns_grant(&association_name, app_root.path(), daemon.path()) {
        Ok(UsernsGrant::AppArmorNotPresent) => {}
        Ok(UsernsGrant::Installed { profile_file }) => {
            println!(
                "AppArmor user-namespace profile installed and loaded: {}",
                profile_file.display()
            );
        }
        Err(error) => {
            let mut leftovers = Vec::new();
            if !publisher_existed
                && binding.bundle_publisher.is_some()
                && let Err(cleanup) = retire_recorded_association(&publisher_name)
            {
                leftovers.push(format!("{publisher_name}: {cleanup:#}"));
            }
            if !node_existed
                && let Err(cleanup) = lillux::retire_host_service(&association_name, &launch)
            {
                leftovers.push(format!("{association_name}: {cleanup:#}"));
            }
            if !leftovers.is_empty() {
                return Err(error.context(format!(
                    "AppArmor user-namespace profile setup failed, and the host services it \
                     followed could not be removed: {}",
                    leftovers.join("; ")
                )));
            }
            return Err(error.context("AppArmor user-namespace profile setup failed"));
        }
    }
    InstalledService::from_installation(installation, app_root.path())?.desired_state()
}

/// What the userns grant step did on this host.
enum UsernsGrant {
    AppArmorNotPresent,
    Installed { profile_file: PathBuf },
}

/// The isolation adapter as the installed core bundle carries it: its path
/// and the sha256 the signed bundle manifest records for its bytes.
struct InstalledIsolationAdapter {
    path: PathBuf,
    sha256: String,
}

/// Read the adapter's path and signed digest from the installed core bundle,
/// verifying it under the node's pinned trust.
fn installed_isolation_adapter(app_root: &Path) -> Result<InstalledIsolationAdapter> {
    let trust_store = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load the node's pinned trust for the isolation adapter")?;
    let records = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
        app_root,
        trust_store: &trust_store,
    }
    .load_registrations()
    .context("load the node's bundle registrations for the isolation adapter")?;
    let core = records
        .iter()
        .find(|record| record.name == ISOLATION_ADAPTER_BUNDLE)
        .with_context(|| {
            format!("the {ISOLATION_ADAPTER_BUNDLE} bundle is not registered on this node")
        })?;
    let captured = ryeos_engine::binary_resolver::capture_bundle_binary_ref(
        ISOLATION_ADAPTER_REF,
        &core.path,
        &trust_store,
    )
    .context("verify the installed isolation adapter against its signed manifest")?;
    Ok(InstalledIsolationAdapter {
        path: captured.identity.absolute_path,
        sha256: captured.identity.content_hash,
    })
}

/// Install the root-owned adapter copy beside the daemon image, then the
/// AppArmor profile that names the daemon and that copy. On a host without
/// AppArmor nothing is written. A failure after the copy was created removes
/// the copy again; the profile step removes its own writes.
fn install_userns_grant(
    association: &str,
    app_root: &Path,
    daemon_executable: &Path,
) -> Result<UsernsGrant> {
    if !lillux::apparmor_present() {
        return Ok(UsernsGrant::AppArmorNotPresent);
    }
    let adapter = installed_isolation_adapter(app_root)?;
    let copy_path = lillux::isolation_adapter_copy_path(daemon_executable)?;
    let copied = lillux::install_isolation_adapter_copy(&adapter.path, &copy_path, &adapter.sha256)
        .context("install the root-owned isolation adapter copy")?;
    match lillux::install_userns_profile(association, daemon_executable, &copy_path) {
        Ok(lillux::UsernsProfileOutcome::AppArmorNotPresent) => Ok(UsernsGrant::AppArmorNotPresent),
        Ok(lillux::UsernsProfileOutcome::Present(state)) => Ok(UsernsGrant::Installed {
            profile_file: state.file,
        }),
        Err(error) => {
            if copied == lillux::IsolationAdapterCopyInstall::Created
                && let Err(cleanup) = lillux::remove_isolation_adapter_copy(&copy_path)
            {
                return Err(error.context(format!(
                    "the isolation adapter copy it created could not be removed: {cleanup:#}"
                )));
            }
            Err(error)
        }
    }
}

/// What `ryeos node doctor` can read, unprivileged, about the node's
/// user-namespace grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernsGrantInspection {
    pub apparmor_present: bool,
    /// The host restricts unprivileged user namespaces through AppArmor.
    pub restricted: bool,
    pub profile_names: [String; 2],
    pub profile_file: lillux::UsernsProfileFileState,
    /// The adapter copy against the installed signed adapter, when the signed
    /// digest could be read.
    pub adapter_copy: Option<lillux::IsolationAdapterCopyState>,
}

/// Read the grant's state for the node at `app_root`. `None` when the node has
/// no host service association: there is nothing host setup installed.
pub fn inspect_userns_grant(app_root: &Path) -> Result<Option<UsernsGrantInspection>> {
    let association = service_name(app_root)?;
    let Some(installation) = lillux::discover_host_service(&association)? else {
        return Ok(None);
    };
    let daemon = installation.launch.executable.clone();
    let copy_path = lillux::isolation_adapter_copy_path(&daemon)?;
    let profile_names = lillux::userns_profile_names(&association)?;
    let apparmor_present = lillux::apparmor_present();
    if !apparmor_present {
        return Ok(Some(UsernsGrantInspection {
            apparmor_present,
            restricted: false,
            profile_names,
            profile_file: lillux::UsernsProfileFileState::Absent,
            adapter_copy: None,
        }));
    }
    let profile_file = lillux::userns_profile_file_state(&association, &daemon, &copy_path)?;
    let adapter_copy = installed_isolation_adapter(app_root)
        .ok()
        .and_then(|adapter| lillux::isolation_adapter_copy_state(&copy_path, &adapter.sha256).ok());
    Ok(Some(UsernsGrantInspection {
        apparmor_present,
        restricted: lillux::process_control::host_userns_restricted_by_apparmor(),
        profile_names,
        profile_file,
        adapter_copy,
    }))
}

/// The sha256 of the installed signed adapter's bytes, as the core bundle's
/// signed manifest records it.
pub fn installed_isolation_adapter_sha256(app_root: &Path) -> Result<String> {
    installed_isolation_adapter(app_root).map(|adapter| adapter.sha256)
}

/// The sha256 of this node's AppArmor profile file, or `None` when host setup
/// installed none (no AppArmor, or never set up).
pub fn userns_profile_file_sha256(app_root: &Path) -> Result<Option<String>> {
    lillux::userns_profile_file_sha256(&service_name(app_root)?)
}

/// Remove the association's AppArmor profile and, unless another remaining
/// host service of this host runs the same daemon image, the adapter copy
/// beside it. Absent pieces are not errors.
fn retire_userns_grant(association: &str, daemon_executable: &Path) -> Result<()> {
    lillux::retire_userns_profile(association)
        .with_context(|| format!("retire the AppArmor profile of {association}"))?;
    let copy_path = lillux::isolation_adapter_copy_path(daemon_executable)?;
    let shared = host_services()?.is_some_and(|services| {
        services.iter().any(|service| {
            service
                .launch
                .as_ref()
                .and_then(|launch| lillux::isolation_adapter_copy_path(&launch.executable).ok())
                .is_some_and(|other| other == copy_path)
        })
    });
    if !shared {
        lillux::remove_isolation_adapter_copy(&copy_path)
            .context("remove the root-owned isolation adapter copy")?;
    }
    Ok(())
}

/// Retire the association `name` exactly as its recorded launch reads, when
/// one exists. Used to remove a publisher association that the node's
/// binding no longer declares.
fn retire_recorded_association(name: &str) -> Result<()> {
    let Some(services) = host_services()? else {
        return Ok(());
    };
    if let Some(service) = services.into_iter().find(|service| service.name == name) {
        lillux::retire_host_service(name, service.retirable_launch()?)?;
    }
    Ok(())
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

/// The publisher association's launch: the same administrator-owned daemon
/// image, entered as the privileged publisher entry for this exact node. The
/// declaration itself is read from the binding at each launch, never from
/// launch arguments.
fn expected_publisher_launch(binding: &HostServiceBinding) -> lillux::HostServiceLaunch {
    lillux::HostServiceLaunch {
        schema_version: 1,
        executable: binding.daemon_executable.clone(),
        arguments: vec![
            "publisher-service".to_owned(),
            "--app-root".to_owned(),
            binding.runtime.app_root.to_string_lossy().into_owned(),
        ],
        environment: Default::default(),
        account: binding.runtime.account.clone(),
    }
}

fn utf8_argument(path: &Path, what: &str) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .with_context(|| format!("{what} cannot be represented in launch arguments"))
}

/// Arguments the node daemon receives from its host-service entry. A declared
/// publisher adds exactly its loopback bind and the bearer file path.
fn node_daemon_arguments(binding: &HostServiceBinding) -> Result<Vec<String>> {
    let mut arguments = vec![
        "--app-root".to_owned(),
        utf8_argument(&binding.runtime.app_root, "host app root")?,
    ];
    if let Some(publisher) = &binding.bundle_publisher {
        arguments.extend([
            "--bundle-publisher-bind".to_owned(),
            publisher.bind.to_string(),
            "--bundle-publisher-bearer-file".to_owned(),
            utf8_argument(&publisher.bearer_file, "publisher bearer file")?,
        ]);
    }
    Ok(arguments)
}

/// Arguments the publisher executable receives. Its CAS root is always the
/// node's own object store, never a declared path.
fn publisher_arguments(
    binding: &HostServiceBinding,
    declaration: &BundlePublisherDeclaration,
) -> Result<Vec<String>> {
    let cas_root = ryeos_engine::roots::RuntimeRoot::new(binding.runtime.app_root.clone())
        .state()
        .join("objects");
    Ok(vec![
        "--bind".to_owned(),
        declaration.bind.to_string(),
        "--publisher-key".to_owned(),
        utf8_argument(&declaration.key_file, "publisher key file")?,
        "--bearer-file".to_owned(),
        utf8_argument(&declaration.bearer_file, "publisher bearer file")?,
        "--cas-root".to_owned(),
        utf8_argument(&cas_root, "publisher CAS root")?,
        "--policy".to_owned(),
        utf8_argument(&declaration.policy_file, "publisher policy file")?,
        "--bundle-release-root".to_owned(),
        utf8_argument(
            &declaration.bundle_release_root,
            "publisher bundle-release root",
        )?,
    ])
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
        let arguments = node_daemon_arguments(&service.binding)?;
        service
            .binding
            .runtime
            .process_scopes
            .exec_controller_with_reserve(
                &service.binding.runtime.account,
                service.binding.runtime.node_resources,
                service.binding.controller_reserve_bytes,
                &executable,
                &arguments,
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

/// Native publisher entry, the privileged twin of `exec_host_service`.
/// Resolve the node's administrator-owned association, require its declared
/// publisher and the node's own desired state, open the publisher executable
/// through its administrator-owned hierarchy and execute that pinned file
/// under the node's account in the publisher's own delegation. Never load
/// node config or policy here; the publisher checks its key, bearer and
/// policy itself after the credential drop.
pub fn exec_publisher_service(app_root: &Path) -> Result<std::convert::Infallible> {
    let name = service_name(app_root)?;
    let installation = lillux::discover_host_service(&name)?
        .context("host service association is absent; refusing publisher startup")?;
    let service = InstalledService::from_installation(installation, app_root)?;
    let publisher = service
        .publisher
        .as_ref()
        .context("host association supervises no bundle publisher")?;
    let started_at = lillux::time::iso8601_now();
    let _gate = service.gate()?;
    service.check_binding()?;
    clear_launch_failure_in(&publisher.directory)?;
    let result = (|| {
        service.check_binding()?;
        let declaration = service
            .binding
            .bundle_publisher
            .as_ref()
            .context("host association declares no bundle publisher")?;
        let process_scopes = service
            .binding
            .bundle_publisher_process_scopes
            .as_ref()
            .context("host association has no bundle publisher process scope")?;
        declaration.validate()?;
        require_launch_allowed(service.desired_state()?, service.upgrade_intent()?.as_ref())?;
        // This entry runs as the association's recorded daemon image; the
        // publisher it executes is the one beside that image, nothing named.
        let own = lillux::current_executable_path().map_err(anyhow::Error::msg)?;
        if own != service.binding.daemon_executable {
            bail!(
                "publisher entry runs as {}, not the associated daemon image {}",
                own.display(),
                service.binding.daemon_executable.display()
            );
        }
        let executable = open_sibling_bundle_publisher(&own)?;
        let arguments = publisher_arguments(&service.binding, declaration)?;
        process_scopes
            .exec_controller(
                &service.binding.runtime.account,
                service.binding.runtime.node_resources,
                &executable,
                &arguments,
                &service.app_root,
                &[],
            )
            .map_err(anyhow::Error::msg)
    })();
    match result {
        Ok(never) => match never {},
        Err(error) => {
            service.check_binding()?;
            record_launch_failure_in(
                &publisher.directory,
                &service.binding_digest,
                &started_at,
                &format!("{error:#}"),
            )
            .context("record failed publisher-service launch")?;
            Err(error)
        }
    }
}

fn clear_launch_failure_in(directory: &PinnedDirectory) -> Result<()> {
    lillux::require_administrator()?;
    if let Some(existing) = directory.open_pinned_regular(OsStr::new(LAUNCH_FAILURE), false)? {
        existing.require_owner(0)?;
        directory.remove_pinned_regular_if_same(&existing)?;
    }
    Ok(())
}

fn record_launch_failure_in(
    directory: &PinnedDirectory,
    binding_digest: &str,
    started_at: &str,
    error: &str,
) -> Result<()> {
    lillux::require_administrator()?;
    let mut end = error.len().min(MAX_HOST_LAUNCH_ERROR_BYTES);
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    let failure = HostLaunchFailure {
        schema_version: HOST_LAUNCH_FAILURE_SCHEMA_VERSION,
        binding_digest: binding_digest.to_owned(),
        pid: std::process::id(),
        started_at: started_at.to_owned(),
        failed_at: lillux::time::iso8601_now(),
        error: error[..end].trim().to_owned(),
    };
    let existing = directory.open_pinned_regular(OsStr::new(LAUNCH_FAILURE), false)?;
    if let Some(file) = &existing {
        file.require_owner(0)?;
    }
    directory.atomic_write_pinned_if_same(
        OsStr::new(LAUNCH_FAILURE),
        existing.as_ref(),
        &serde_json::to_vec(&failure)?,
        0o644,
        crate::NODE_TEMP_PURPOSE,
    )
}

fn read_launch_failure_in(
    directory: &PinnedDirectory,
    binding_digest: &str,
) -> Result<Option<HostLaunchFailure>> {
    let Some(file) = directory.open_pinned_regular(OsStr::new(LAUNCH_FAILURE), false)? else {
        return Ok(None);
    };
    file.require_owner(0)?;
    let failure: HostLaunchFailure = serde_json::from_slice(
        &file.read_stable_bounded(&file.observation()?, MAX_HOST_DOCUMENT_BYTES)?,
    )?;
    if failure.schema_version != HOST_LAUNCH_FAILURE_SCHEMA_VERSION
        || failure.binding_digest != binding_digest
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

/// Native associations RyeOS host setup names `ryeos-<digest>`.
const HOST_SERVICE_PREFIX: &str = "ryeos-";

/// One native host-service association named like a RyeOS node service, read
/// from its recorded launch only. Nothing here loads node configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeHostService {
    pub name: String,
    /// Which RyeOS service the recorded launch is, when it is one.
    pub kind: Option<HostServiceKind>,
    /// The app root the recorded launch serves, when it is a RyeOS node or
    /// publisher launch for exactly this association name.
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
            let (kind, app_root) = recorded_app_root(&name, &launch)?;
            Ok((kind, app_root, launch))
        });
        match classified {
            Ok((kind, app_root, launch)) => Self {
                name,
                kind: Some(kind),
                app_root: Some(app_root),
                activated,
                problem: None,
                log_problem,
                launch: Some(launch),
            },
            Err(error) => Self {
                name,
                kind: None,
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
/// and its name is the digest of that root. A node's publisher service
/// records exactly `publisher-service --app-root <root>` under the node's
/// name with the publisher suffix.
fn recorded_app_root(
    name: &str,
    launch: &lillux::HostServiceLaunch,
) -> Result<(HostServiceKind, PathBuf)> {
    let [verb, flag, root] = launch.arguments.as_slice() else {
        bail!("recorded launch is not a RyeOS node host-service launch");
    };
    let kind = match (verb.as_str(), flag.as_str()) {
        ("host-service", "--app-root") => HostServiceKind::Node,
        ("publisher-service", "--app-root") => HostServiceKind::Publisher,
        _ => bail!("recorded launch is not a RyeOS node host-service launch"),
    };
    let root = PathBuf::from(root);
    let node_name = service_name(&root)?;
    let expected = match kind {
        HostServiceKind::Node => node_name,
        HostServiceKind::Publisher => publisher_service_name(&node_name),
    };
    if expected != name {
        bail!(
            "recorded app root {} does not belong to association {name}",
            root.display()
        );
    }
    Ok((kind, root))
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

/// Administrator-only retirement of the host services associated with one
/// app root: its publisher service first, then its node service, each
/// exactly as its recorded launch reads. The node must be stopped; nothing is
/// written in the app root. `Ok(false)` means no service is associated with
/// it.
pub fn retire_host_service(app_root: &Path) -> Result<bool> {
    lillux::require_administrator()?;
    let name = service_name(app_root)?;
    let publisher_name = publisher_service_name(&name);
    let services = host_services()?
        .context("this host has no readable native service directory; nothing to retire")?;
    let node = services.iter().find(|service| service.name == name);
    let publisher = services
        .iter()
        .find(|service| service.name == publisher_name);
    if node.is_none() && publisher.is_none() {
        return Ok(false);
    }
    let node_launch = node.map(NodeHostService::retirable_launch).transpose()?;
    let publisher_launch = publisher
        .map(NodeHostService::retirable_launch)
        .transpose()?;
    let _exclusion = require_stopped_for_retirement(app_root)?;
    if let Some(launch) = publisher_launch {
        lillux::retire_host_service(&publisher_name, launch)
            .with_context(|| format!("retire bundle publisher host service {publisher_name}"))?;
    }
    if let Some(launch) = node_launch {
        lillux::retire_host_service(&name, launch)?;
    }
    if let Some(launch) = node_launch.or(publisher_launch) {
        retire_userns_grant(&name, &launch.executable)?;
    }
    Ok(true)
}

/// Administrator-only sweep: retire every RyeOS node or publisher service
/// whose recorded app root no longer exists, publishers first, re-checking
/// each root just before retiring it. Returns the associations retired.
pub fn retire_orphaned_host_services() -> Result<Vec<NodeHostService>> {
    lillux::require_administrator()?;
    let mut orphans = orphaned_host_services()?
        .context("this host has no readable native service directory; nothing to retire")?;
    orphans.sort_by_key(|service| service.kind != Some(HostServiceKind::Publisher));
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
        let association = service
            .name
            .strip_suffix(PUBLISHER_SERVICE_SUFFIX)
            .unwrap_or(&service.name);
        retire_userns_grant(association, &launch.executable)?;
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
        clear_launch_failure_in(&self.directory)
    }

    fn record_launch_failure(&self, started_at: &str, error: &str) -> Result<()> {
        lillux::require_administrator()?;
        self.check_binding()?;
        record_launch_failure_in(&self.directory, &self.binding_digest, started_at, error)
    }

    pub fn launch_failure(&self) -> Result<Option<HostLaunchFailure>> {
        read_launch_failure_in(&self.directory, &self.binding_digest)
    }

    /// Whether the node declares a supervised bundle publisher.
    pub fn supervises_publisher(&self) -> bool {
        self.publisher.is_some()
    }

    /// The publisher's recorded pre-exec launch failure, when the node
    /// declares a publisher and its last launch failed before exec.
    pub fn publisher_launch_failure(&self) -> Result<Option<HostLaunchFailure>> {
        match &self.publisher {
            Some(publisher) => read_launch_failure_in(&publisher.directory, &self.binding_digest),
            None => Ok(None),
        }
    }

    /// The publisher association's supervisor answers, when one is declared.
    pub fn check_publisher_supervisor(&self) -> Result<()> {
        self.check_binding()?;
        match &self.publisher {
            Some(publisher) => publisher.supervisor.check_available(),
            None => bail!("host association supervises no bundle publisher"),
        }
    }

    fn check_publisher_available(&self) -> Result<()> {
        match &self.publisher {
            Some(publisher) => publisher.supervisor.check_available(),
            None => Ok(()),
        }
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
        require_current_binding_schema(&raw, expected_root)?;
        let binding: HostServiceBinding = serde_json::from_slice(&raw)?;
        require_one_reserve(&binding)?;
        let app_root = binding.runtime.validate(expected_root)?;
        if launch != expected_native_launch(&binding) {
            bail!("native host service launch differs from its application association");
        }
        let publisher = discover_publisher_association(&binding, expected_root)?;
        let binding_digest = lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(&binding)?)?.as_bytes(),
        );
        Ok(Self {
            binding,
            directory,
            app_root,
            binding_digest,
            supervisor,
            publisher,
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

    /// The phase of an open host upgrade journal, or `None` when no upgrade
    /// is open. The journal is root-owned and world-readable, so this is a
    /// read-only observation any account may make.
    pub fn open_upgrade_phase(&self) -> Result<Option<UpgradePhase>> {
        Ok(self.upgrade_intent()?.map(|intent| intent.phase))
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
                if metadata.pid != Some(target.pid()) {
                    bail!("running daemon is not the exact restored installation generation");
                }
                // The daemon is not dumpable, so its image cannot be read from
                // here. It proves the digest of its own image under the node
                // key; a daemon that cannot sign proves nothing and is refused.
                crate::daemon_identity::require_proven_digest(
                    target.identity(),
                    expected_daemon_sha256,
                )?;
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
        self.supervisor.check_available()?;
        self.check_publisher_available()
    }

    pub fn check_start_allowed(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        require_launch_allowed(DesiredState::Up, self.upgrade_intent()?.as_ref())?;
        self.supervisor.check_available()?;
        self.check_publisher_available()
    }

    /// Want the node up. Its publisher, when declared, is requested up first
    /// so it is serving before the daemon may reach it; both follow the one
    /// desired state recorded here.
    pub fn request_up(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        require_launch_allowed(DesiredState::Up, self.upgrade_intent()?.as_ref())?;
        self.supervisor.check_available()?;
        self.check_publisher_available()?;
        self.set_desired(DesiredState::Up)?;
        if let Some(publisher) = &self.publisher {
            publisher.supervisor.request_up()?;
        }
        self.supervisor.request_up()
    }

    /// The publisher goes down after the node, so the daemon never runs
    /// without the publisher it was launched to reach.
    fn publisher_down(&self) -> Result<()> {
        match &self.publisher {
            Some(publisher) => publisher.supervisor.request_down(),
            None => Ok(()),
        }
    }

    pub fn request_down(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.request_down()?;
        self.publisher_down()
    }

    /// Want the service down and wait until the supervisor reports its
    /// process gone. Down intent is recorded first, as for `request_down`.
    /// A declared publisher is then brought down and waited for too.
    pub fn wait_down(&self, timeout: std::time::Duration) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.wait_down(timeout)?;
        match &self.publisher {
            Some(publisher) => publisher.supervisor.wait_down(timeout),
            None => Ok(()),
        }
    }

    /// The supervisor ends its exact service process after a graceful stop
    /// could not. Durable down intent first, so nothing relaunches it.
    pub fn force_down(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.force_down()?;
        self.publisher_down()
    }

    /// Self-inhibition by the placed controller as it exits: record the
    /// service as wanted down and keep the supervisor from restarting it,
    /// without signalling the exiting controller. A supervisor relaunch
    /// after an ordinary exit never comes here, so it leaves the publisher
    /// running.
    pub fn inhibit_restart(&self) -> Result<()> {
        let _gate = self.gate()?;
        self.check_binding()?;
        self.supervisor.check_available()?;
        self.set_desired(DesiredState::Down)?;
        self.supervisor.inhibit_restart()?;
        self.publisher_down()
    }
}

/// The publisher association beside one node's, checked against the binding:
/// present with exactly its derived launch when a publisher is declared,
/// absent otherwise.
fn discover_publisher_association(
    binding: &HostServiceBinding,
    expected_root: &Path,
) -> Result<Option<PublisherAssociation>> {
    match (
        &binding.bundle_publisher,
        &binding.bundle_publisher_process_scopes,
    ) {
        (Some(declaration), Some(process_scopes)) => {
            declaration.validate()?;
            process_scopes.validate().map_err(anyhow::Error::msg)?;
        }
        (None, None) => {}
        _ => bail!(
            "host association declares a bundle publisher without its process scope, or a \
             process scope without a publisher"
        ),
    }
    let name = publisher_service_name(&service_name(expected_root)?);
    match (
        binding.bundle_publisher.is_some(),
        lillux::discover_host_service(&name)?,
    ) {
        (true, Some(installation)) => {
            if installation.launch != expected_publisher_launch(binding) {
                bail!(
                    "bundle publisher host service launch differs from its application association"
                );
            }
            installation.state_directory.require_owner(0)?;
            Ok(Some(PublisherAssociation {
                directory: installation.state_directory,
                supervisor: installation.controller,
            }))
        }
        (false, None) => Ok(None),
        (true, None) => bail!(
            "host association declares a bundle publisher, but its host service {name} is \
             absent; re-run `ryeos node host setup --confirm`"
        ),
        (false, Some(_)) => bail!(
            "bundle publisher host service {name} exists, but the host association declares \
             no publisher; re-run `ryeos node host setup --confirm`"
        ),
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
        std::fs::create_dir_all(app_root.join(".ryeos/node")).unwrap();
        std::fs::create_dir_all(app_root.join(".ryeos/state")).unwrap();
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
                "controller_reserve_bytes": 67108864,
                "process_scopes": {
                    "version": 3,
                    "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope"}
                }
            },
            "daemon_executable": "/usr/bin/ryeosd",
            "controller_reserve_bytes": 67108864,
            "controller_oom_score_adj": -500
        }))
        .unwrap()
    }

    #[test]
    fn the_runtime_reserve_equals_the_host_services() {
        let binding = current_host_binding();
        require_one_reserve(&binding).unwrap();
        assert_eq!(
            binding.runtime.job_memory_ceiling(),
            Some(268435456 - binding.controller_reserve_bytes)
        );
        for runtime_reserve in [serde_json::json!(33554432), serde_json::Value::Null] {
            let mut edited = serde_json::to_value(current_host_binding()).unwrap();
            edited["runtime"]["controller_reserve_bytes"] = runtime_reserve.clone();
            let edited: HostServiceBinding = serde_json::from_value(edited).unwrap();
            let error = require_one_reserve(&edited).unwrap_err().to_string();
            assert!(
                error.starts_with("host_service_reserve_mismatch"),
                "{runtime_reserve}: {error}"
            );
        }
    }

    #[test]
    fn a_schema_five_binding_is_refused_typed_with_its_cure() {
        // Schema 5 embedded a runtime binding without the controller reserve.
        let mut stale = serde_json::to_value(current_host_binding()).unwrap();
        stale["schema_version"] = 5.into();
        stale["runtime"]["schema_version"] = 2.into();
        stale["runtime"]
            .as_object_mut()
            .unwrap()
            .remove("controller_reserve_bytes");
        let raw = serde_json::to_vec(&stale).unwrap();
        let app = Path::new("/home/op/.local/share/ryeos");
        let error = require_current_binding_schema(&raw, app)
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("host_service_binding_stale"), "{error}");
        assert!(error.contains("schema 5"), "{error}");
        for step in [
            "`ryeos stop --app-root /home/op/.local/share/ryeos`",
            "`ryeos node host retire --confirm --app-root /home/op/.local/share/ryeos`",
            "`ryeos node host setup --confirm --app-root /home/op/.local/share/ryeos \
             --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> \
             --controller-oom-score-adj <n>`",
        ] {
            assert!(error.contains(step), "missing {step} in {error}");
        }
        let current = serde_json::to_vec(&current_host_binding()).unwrap();
        assert!(require_current_binding_schema(&current, app).is_ok());
        let unversioned = br#"{"runtime":{}}"#;
        assert!(
            require_current_binding_schema(unversioned, app)
                .unwrap_err()
                .to_string()
                .contains("schema none")
        );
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

    fn declaration() -> BundlePublisherDeclaration {
        BundlePublisherDeclaration {
            key_file: PathBuf::from("/srv/publisher/key.pem"),
            bearer_file: PathBuf::from("/srv/publisher/bearer"),
            policy_file: PathBuf::from("/srv/publisher/policy.json"),
            bundle_release_root: PathBuf::from("/srv/publisher/bundle-release"),
            bind: "127.0.0.1:7411".parse().unwrap(),
        }
    }

    fn binding_with_publisher() -> HostServiceBinding {
        let mut binding = current_host_binding();
        binding.bundle_publisher = Some(declaration());
        binding.bundle_publisher_process_scopes = Some(
            serde_json::from_value(serde_json::json!({
                "version": 3,
                "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope-publisher"}
            }))
            .unwrap(),
        );
        binding
    }

    #[test]
    fn publisher_declaration_requires_normalized_absolute_paths_and_a_loopback_bind() {
        declaration().validate().unwrap();
        let ipv6 = BundlePublisherDeclaration {
            bind: "[::1]:7411".parse().unwrap(),
            ..declaration()
        };
        ipv6.validate().unwrap();

        let relative = BundlePublisherDeclaration {
            key_file: PathBuf::from("srv/publisher/key.pem"),
            ..declaration()
        };
        assert!(relative.validate().is_err());
        for path in [
            "/srv/../publisher/key.pem",
            "/srv/./publisher/key.pem",
            "/srv//publisher/key.pem",
            "/srv/publisher/",
            "/",
        ] {
            let traversal = BundlePublisherDeclaration {
                policy_file: PathBuf::from(path),
                ..declaration()
            };
            assert!(traversal.validate().is_err(), "{path}");
        }
        let exposed = BundlePublisherDeclaration {
            bind: "0.0.0.0:7411".parse().unwrap(),
            ..declaration()
        };
        let error = exposed.validate().unwrap_err();
        assert!(format!("{error:#}").contains("loopback"), "{error:#}");

        let mut unknown = serde_json::to_value(declaration()).unwrap();
        unknown["cas_root"] = serde_json::json!("/elsewhere");
        assert!(serde_json::from_value::<BundlePublisherDeclaration>(unknown).is_err());
    }

    #[test]
    fn a_declaration_cannot_name_the_program_root_supervises() {
        // The publisher program is never declared: a declaration naming one,
        // such as /usr/bin/env, is refused before anything runs.
        let mut named = serde_json::to_value(declaration()).unwrap();
        named["executable"] = serde_json::json!("/usr/bin/env");
        assert!(serde_json::from_value::<BundlePublisherDeclaration>(named).is_err());
    }

    #[test]
    fn declared_paths_with_control_characters_or_quotes_are_refused() {
        for path in [
            "/srv/publisher/key\npem",
            "/srv/publisher/key\u{0}pem",
            "/srv/publisher/key\"pem",
            "/srv/publisher/key'pem",
            "/srv/publisher/key\\pem",
        ] {
            let unsafe_path = BundlePublisherDeclaration {
                key_file: PathBuf::from(path),
                ..declaration()
            };
            assert!(unsafe_path.validate().is_err(), "{path:?}");
        }
        let newline = BundlePublisherDeclaration {
            bearer_file: PathBuf::from("/srv/publisher/bear\ner"),
            ..declaration()
        };
        let error = newline.validate().unwrap_err();
        assert!(
            format!("{error:#}").contains("control character"),
            "{error:#}"
        );
    }

    #[test]
    fn the_publisher_is_only_ever_the_sibling_of_the_checking_binary() {
        // A test binary runs from a build directory the test account owns, so
        // its sibling is refused: the publisher must sit in an
        // administrator-owned hierarchy beside the checking binary.
        assert!(open_own_sibling_bundle_publisher().is_err());
        let root = tempfile::tempdir().unwrap();
        let daemon = root.path().join("ryeosd");
        std::fs::write(&daemon, b"daemon").unwrap();
        std::fs::write(
            root.path().join(BUNDLE_PUBLISHER_EXECUTABLE_NAME),
            b"publisher",
        )
        .unwrap();
        let error = open_sibling_bundle_publisher(&daemon).unwrap_err();
        assert!(
            format!("{error:#}").contains("administrator-owned"),
            "{error:#}"
        );
        assert!(open_sibling_bundle_publisher(Path::new("/usr/bin/env")).is_err());
    }

    #[test]
    fn schema_six_binding_names_a_publisher_only_when_declared() {
        assert_eq!(HOST_SERVICE_BINDING_SCHEMA_VERSION, 6);
        let plain =
            lillux::canonical_json(&serde_json::to_value(current_host_binding()).unwrap()).unwrap();
        assert!(!plain.contains("bundle_publisher"), "{plain}");

        let declared =
            lillux::canonical_json(&serde_json::to_value(binding_with_publisher()).unwrap())
                .unwrap();
        assert!(declared.contains("\"bundle_publisher\""), "{declared}");
        assert!(
            declared.contains("\"bundle_publisher_process_scopes\""),
            "{declared}"
        );
        let round_trip: HostServiceBinding = serde_json::from_str(&declared).unwrap();
        assert_eq!(round_trip.bundle_publisher, Some(declaration()));
    }

    #[test]
    fn publisher_launch_is_derived_exactly_from_the_binding() {
        let binding = binding_with_publisher();
        let launch = expected_publisher_launch(&binding);
        assert_eq!(launch.executable, binding.daemon_executable);
        assert_eq!(
            launch.arguments,
            ["publisher-service", "--app-root", "/node"]
        );
        assert!(launch.environment.is_empty());
        assert_eq!(launch.account, binding.runtime.account);
        // The node's own recorded launch is unchanged by a declaration.
        assert_eq!(
            expected_native_launch(&binding).arguments,
            ["host-service", "--app-root", "/node"]
        );

        assert_eq!(
            node_daemon_arguments(&current_host_binding()).unwrap(),
            ["--app-root", "/node"]
        );
        assert_eq!(
            node_daemon_arguments(&binding).unwrap(),
            [
                "--app-root",
                "/node",
                "--bundle-publisher-bind",
                "127.0.0.1:7411",
                "--bundle-publisher-bearer-file",
                "/srv/publisher/bearer",
            ]
        );
        assert_eq!(
            publisher_arguments(&binding, &declaration()).unwrap(),
            [
                "--bind",
                "127.0.0.1:7411",
                "--publisher-key",
                "/srv/publisher/key.pem",
                "--bearer-file",
                "/srv/publisher/bearer",
                "--cas-root",
                "/node/.ryeos/state/objects",
                "--policy",
                "/srv/publisher/policy.json",
                "--bundle-release-root",
                "/srv/publisher/bundle-release",
            ]
        );
    }

    #[test]
    fn recorded_launch_classifies_node_and_publisher_associations() {
        let root = Path::new("/a/node");
        let node_name = service_name(root).unwrap();
        let publisher_name = publisher_service_name(&node_name);
        assert_eq!(publisher_name, format!("{node_name}-publisher"));

        let node = node_launch(&["host-service", "--app-root", "/a/node"]);
        assert_eq!(
            recorded_app_root(&node_name, &node).unwrap(),
            (HostServiceKind::Node, root.to_path_buf())
        );
        let publisher = node_launch(&["publisher-service", "--app-root", "/a/node"]);
        assert_eq!(
            recorded_app_root(&publisher_name, &publisher).unwrap(),
            (HostServiceKind::Publisher, root.to_path_buf())
        );

        // Each launch belongs to exactly its own name.
        assert!(recorded_app_root(&publisher_name, &node).is_err());
        assert!(recorded_app_root(&node_name, &publisher).is_err());
        let other = publisher_service_name(&service_name(Path::new("/b/node")).unwrap());
        assert!(recorded_app_root(&other, &publisher).is_err());

        let classified = NodeHostService::from_association(lillux::HostServiceAssociation {
            name: publisher_name.clone(),
            launch: Ok(publisher.clone()),
            activated: true,
            log_directory: Ok(()),
        });
        assert_eq!(classified.kind, Some(HostServiceKind::Publisher));
        assert_eq!(classified.problem, None);
        assert!(classified.retirable_launch().is_ok());

        let misnamed = NodeHostService::from_association(lillux::HostServiceAssociation {
            name: other,
            launch: Ok(publisher),
            activated: true,
            log_directory: Ok(()),
        });
        assert_eq!(misnamed.kind, None);
        assert!(misnamed.problem.is_some());
        assert!(misnamed.retirable_launch().is_err());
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
