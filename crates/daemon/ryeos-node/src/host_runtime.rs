//! Protected host-runtime authority shared by native and external supervisors.
//!
//! This binds one exact node/account to Lillux's opaque process-scope
//! configuration. Native lifecycle state and externally mounted launch
//! documents are transports for this same contract; neither node policy nor a
//! workload may author it.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::{InheritedReadonlyDocument, PinnedDirectory, PinnedDirectoryIdentity};
use serde::{Deserialize, Serialize};

pub const HOST_RUNTIME_BINDING_SCHEMA_VERSION: u32 = 4;
/// Provider id of a binding the native host service installed and placed.
pub const HOST_SERVICE_PROVIDER: &str = "host_service";
/// Provider id of a binding an external supervisor prepared and handed in,
/// without an OCI lifecycle.
pub const EXTERNAL_CONTROLLER_PROVIDER: &str = "external_controller";
/// Provider id of a binding an OCI hook prepared from the container's own
/// lifecycle cgroup.
pub const EXTERNAL_CONTROLLER_OCI_PROVIDER: &str = "external_controller:oci";

/// One selected host runtime and the transport that delivered it. The
/// capability report names the transport as the provider of every per-scope
/// proof, so a floor can say which transports it accepts.
#[derive(Debug, Clone, Copy)]
pub struct SelectedHostRuntime<'a> {
    pub binding: &'a HostRuntimeBinding,
    pub provider: &'static str,
}
pub const HOST_RUNTIME_AUTHORITY_FD_ENV: &str = "RYEOS_HOST_RUNTIME_AUTHORITY_FD";
const MAX_HOST_RUNTIME_DOCUMENT_BYTES: u64 = 64 * 1024;
/// A host runtime binding with neither an OCI lifecycle nor a controller
/// reserve: an edited null cannot drop a provisioned node's job ceiling.
pub const HOST_RUNTIME_RESERVE_ABSENT: &str = "host_runtime_reserve_absent";

/// The platform unlock source a host runtime hands its daemon. The binding
/// records only the path of the file, never the secret; the daemon checks
/// the file itself at every start, as it does for any named source.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HostRuntimePlatformUnlock {
    /// The document carries no `platform_unlock_file`. Never written; a
    /// binding read this way is refused at validation.
    #[default]
    Absent,
    /// An explicit null: the daemon is given no source and starts locked.
    Locked,
    /// The file the daemon opens its platform-held key files with, passed to
    /// it as `--platform-unlock-file`.
    File(PathBuf),
}

impl HostRuntimePlatformUnlock {
    /// The source for an optional file: the file when one is named, else a
    /// locked start.
    pub fn from_file(path: Option<PathBuf>) -> Self {
        match path {
            Some(path) => Self::File(path),
            None => Self::Locked,
        }
    }

    /// The named file, when the binding names one.
    pub fn file(&self) -> Option<&Path> {
        match self {
            Self::File(path) => Some(path),
            Self::Absent | Self::Locked => None,
        }
    }

    fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl Serialize for HostRuntimePlatformUnlock {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.file().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HostRuntimePlatformUnlock {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<PathBuf>::deserialize(deserializer).map(Self::from_file)
    }
}

/// A host runtime binding that does not carry `platform_unlock_file`. The
/// field is required: a node that starts locked says so with an explicit
/// null, so a binding never reads as "no secret" by omission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRuntimePlatformUnlockMissing;

impl HostRuntimePlatformUnlockMissing {
    pub const CODE: &'static str = "host_runtime_binding_platform_unlock_missing";

    /// The stable refusal code.
    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

impl std::fmt::Display for HostRuntimePlatformUnlockMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: the host runtime binding has no `platform_unlock_file`; write the absolute \
             path of the node's platform unlock file, or null for a node that starts locked",
            Self::CODE
        )
    }
}

impl std::error::Error for HostRuntimePlatformUnlockMissing {}

/// Administrator-selected host runtime for one exact node incarnation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRuntimeBinding {
    pub schema_version: u32,
    pub app_root: PathBuf,
    pub app_root_identity: PinnedDirectoryIdentity,
    pub node_fingerprint: String,
    pub account: lillux::ControllerAccount,
    pub node_resources: lillux::ProcessScopeResourceLimits,
    /// Memory kept for the daemon, from the administrator's node resources.
    /// A job's own ceiling is the envelope less this. Always written: null
    /// only on a binding an OCI hook captured, whose generation carries no
    /// reserve, and there no job ceiling exists.
    #[serde(deserialize_with = "Option::deserialize")]
    pub controller_reserve_bytes: Option<u64>,
    pub process_scopes: lillux::ProcessScopeConfiguration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_lifecycle: Option<lillux::OciLifecycleGeneration>,
    /// The platform unlock file the daemon is started with: a path, or an
    /// explicit null for a daemon that starts locked. Required.
    #[serde(default, skip_serializing_if = "HostRuntimePlatformUnlock::is_absent")]
    pub platform_unlock_file: HostRuntimePlatformUnlock,
}

impl HostRuntimeBinding {
    /// Host-adapter publication for a path observed through an OCI init mount
    /// namespace. The stored path is the container spelling; physical identity
    /// and node identity come from the already-pinned observed directory.
    pub fn capture_oci_observed(
        observed_app_root: &PinnedDirectory,
        runtime_app_root: PathBuf,
        account: lillux::ControllerAccount,
        node_resources: lillux::ProcessScopeResourceLimits,
        process_scopes: lillux::ProcessScopeConfiguration,
        oci_lifecycle: lillux::OciLifecycleGeneration,
        platform_unlock_file: HostRuntimePlatformUnlock,
    ) -> Result<Self> {
        if platform_unlock_file.is_absent() {
            return Err(HostRuntimePlatformUnlockMissing.into());
        }
        account.validate().map_err(anyhow::Error::msg)?;
        node_resources.validate().map_err(anyhow::Error::msg)?;
        account.require_directory_owner(observed_app_root)?;
        process_scopes.validate().map_err(anyhow::Error::msg)?;
        oci_lifecycle.validate().map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            node_resources == oci_lifecycle.node_resources(),
            "host runtime node envelope differs from OCI generation"
        );
        process_scopes
            .require_oci_generation_as_administrator(&account, &oci_lifecycle)
            .map_err(anyhow::Error::msg)?;
        if !runtime_app_root.is_absolute() || runtime_app_root.parent().is_none() {
            bail!("OCI runtime app root must be an absolute non-root path");
        }
        let identity_path =
            Path::new(ryeos_engine::AI_DIR).join("node/identity/public-identity.json");
        let identity_file = observed_app_root
            .open_pinned_regular_descendant(&identity_path, false)?
            .context("OCI app root has no node public identity")?;
        let observation = identity_file.observation()?;
        let identity: ryeos_node_runtime::identity::PublicIdentityDoc = serde_json::from_slice(
            &identity_file.read_stable_bounded(&observation, MAX_HOST_RUNTIME_DOCUMENT_BYTES)?,
        )?;
        Ok(Self {
            schema_version: HOST_RUNTIME_BINDING_SCHEMA_VERSION,
            app_root: runtime_app_root,
            app_root_identity: observed_app_root.identity()?,
            node_fingerprint: identity.verified_fingerprint()?,
            account,
            node_resources,
            controller_reserve_bytes: None,
            process_scopes,
            oci_lifecycle: Some(oci_lifecycle),
            platform_unlock_file,
        })
    }

    /// A binding for a node whose administrator set its resources: the
    /// envelope and the controller reserve come from the one record, so the
    /// reserve here always equals the host service's.
    pub fn capture(
        app_root: &PinnedDirectory,
        node_fingerprint: String,
        account: lillux::ControllerAccount,
        node_resources: &lillux::NodeHostResources,
        process_scopes: lillux::ProcessScopeConfiguration,
        platform_unlock_file: HostRuntimePlatformUnlock,
    ) -> Result<Self> {
        node_resources
            .validate()
            .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))?;
        let binding = Self::unchecked(
            app_root,
            node_fingerprint,
            account,
            node_resources.envelope(),
            Some(node_resources.controller_reserve_bytes),
            process_scopes,
            platform_unlock_file,
        )?;
        binding.validate(app_root.path())?;
        Ok(binding)
    }

    fn unchecked(
        app_root: &PinnedDirectory,
        node_fingerprint: String,
        account: lillux::ControllerAccount,
        node_resources: lillux::ProcessScopeResourceLimits,
        controller_reserve_bytes: Option<u64>,
        process_scopes: lillux::ProcessScopeConfiguration,
        platform_unlock_file: HostRuntimePlatformUnlock,
    ) -> Result<Self> {
        Ok(Self {
            schema_version: HOST_RUNTIME_BINDING_SCHEMA_VERSION,
            app_root: app_root.path().to_path_buf(),
            app_root_identity: app_root.identity()?,
            node_fingerprint,
            account,
            node_resources,
            controller_reserve_bytes,
            process_scopes,
            oci_lifecycle: None,
            platform_unlock_file,
        })
    }

    /// The memory one job may be given: the envelope less the controller
    /// reserve. None where the binding carries no reserve (an OCI-captured
    /// node), and then no job has a ceiling of its own.
    pub fn job_memory_ceiling(&self) -> Option<u64> {
        self.controller_reserve_bytes.map(|reserve| {
            self.node_resources
                .maximum_memory_bytes
                .saturating_sub(reserve)
        })
    }

    /// Validate the complete protected binding and return the exact pinned app
    /// root. This never creates, repairs or reinterprets node state.
    pub fn validate(&self, expected_root: &Path) -> Result<PinnedDirectory> {
        let app_root = self.validate_common(expected_root)?;
        if let Some(lifecycle) = &self.oci_lifecycle {
            self.process_scopes
                .require_oci_generation_as_controller(&self.account, lifecycle)
                .map_err(anyhow::Error::msg)?;
        }
        Ok(app_root)
    }

    /// Privileged bootstrap validation. Root observes the selected controller
    /// account and exact prepared delegation; it never enters the ordinary
    /// controller-side provider opener under a false current-UID assumption.
    pub fn validate_as_administrator(&self, expected_root: &Path) -> Result<PinnedDirectory> {
        lillux::require_administrator()?;
        let app_root = self.validate_common(expected_root)?;
        if let Some(lifecycle) = &self.oci_lifecycle {
            self.process_scopes
                .require_oci_generation_as_administrator(&self.account, lifecycle)
                .map_err(anyhow::Error::msg)?;
        }
        Ok(app_root)
    }

    fn validate_common(&self, expected_root: &Path) -> Result<PinnedDirectory> {
        if self.schema_version != HOST_RUNTIME_BINDING_SCHEMA_VERSION
            || self.app_root != expected_root
            || !self.app_root.is_absolute()
            || self.app_root.parent().is_none()
        {
            bail!("host runtime has a wrong epoch or app root");
        }
        if self.platform_unlock_file.is_absent() {
            return Err(HostRuntimePlatformUnlockMissing.into());
        }
        self.account.validate().map_err(anyhow::Error::msg)?;
        self.node_resources.validate().map_err(anyhow::Error::msg)?;
        match (self.controller_reserve_bytes, &self.oci_lifecycle) {
            (None, None) => bail!(
                "{HOST_RUNTIME_RESERVE_ABSENT}: a host runtime without an OCI lifecycle must \
                 carry the controller reserve its administrator set"
            ),
            (Some(reserve), _)
                if reserve == 0 || reserve >= self.node_resources.maximum_memory_bytes =>
            {
                bail!(
                    "node_resources_reserve_outside_envelope: the controller reserve ({reserve} \
                     bytes) must be positive and below the node memory ceiling ({} bytes)",
                    self.node_resources.maximum_memory_bytes
                )
            }
            _ => {}
        }
        if let Some(lifecycle) = &self.oci_lifecycle {
            lifecycle.validate().map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                self.node_resources == lifecycle.node_resources(),
                "host runtime node envelope differs from OCI generation"
            );
        }
        self.process_scopes.validate().map_err(anyhow::Error::msg)?;
        if let Err(error) = lillux::crypto::Fingerprint::parse(&self.node_fingerprint) {
            bail!("host runtime has an invalid node public identity: {error}");
        }
        let app_root =
            PinnedDirectory::open(expected_root)?.context("host-runtime app root is absent")?;
        self.account.require_directory_owner(&app_root)?;
        if app_root.identity()? != self.app_root_identity {
            bail!("host-runtime app root has been replaced");
        }
        let identity_path =
            Path::new(ryeos_engine::AI_DIR).join("node/identity/public-identity.json");
        let identity_file = app_root
            .open_pinned_regular_descendant(&identity_path, false)?
            .context("host-runtime node public identity is absent")?;
        let observation = identity_file.observation()?;
        let identity: ryeos_node_runtime::identity::PublicIdentityDoc = serde_json::from_slice(
            &identity_file.read_stable_bounded(&observation, MAX_HOST_RUNTIME_DOCUMENT_BYTES)?,
        )?;
        if identity.verified_fingerprint()? != self.node_fingerprint {
            bail!("host-runtime node identity changed");
        }
        Ok(app_root)
    }

    pub fn capture_oci(
        app_root: &PinnedDirectory,
        node_fingerprint: String,
        account: lillux::ControllerAccount,
        node_resources: lillux::ProcessScopeResourceLimits,
        process_scopes: lillux::ProcessScopeConfiguration,
        oci_lifecycle: lillux::OciLifecycleGeneration,
        platform_unlock_file: HostRuntimePlatformUnlock,
    ) -> Result<Self> {
        let mut binding = Self::unchecked(
            app_root,
            node_fingerprint,
            account,
            node_resources,
            None,
            process_scopes,
            platform_unlock_file,
        )?;
        binding.oci_lifecycle = Some(oci_lifecycle);
        binding.validate_as_administrator(app_root.path())?;
        Ok(binding)
    }

    pub fn verify_loaded_node_identity(
        &self,
        identity: &ryeos_node_runtime::identity::NodeIdentity,
    ) -> Result<()> {
        self.account.require_current_process()?;
        self.validate(&self.app_root)?;
        if identity.fingerprint() != self.node_fingerprint {
            bail!("loaded node signing identity differs from host-runtime authority");
        }
        Ok(())
    }

    /// The arguments the daemon is started with on this runtime: its exact app
    /// root and, when the binding names one, its platform unlock file. A null
    /// source adds nothing, and the daemon starts locked. The file itself is
    /// checked by the daemon at start, as any named source is.
    pub fn daemon_arguments(&self) -> Result<Vec<String>> {
        let root = self
            .app_root
            .to_str()
            .context("host-runtime app root is not UTF-8")?;
        let mut arguments = vec!["--app-root".to_owned(), root.to_owned()];
        if let Some(path) = self.platform_unlock_file.file() {
            let path = path
                .to_str()
                .context("host-runtime platform unlock file is not UTF-8")?;
            arguments.extend([
                crate::platform_unlock::FILE_FLAG.to_owned(),
                path.to_owned(),
            ]);
        }
        Ok(arguments)
    }

    /// The external route this binding came by, as the capability report
    /// names it: through an OCI hook when it carries an OCI lifecycle, else
    /// an externally prepared controller leaf. A binding the native host
    /// service installed is named by its transport, not by the binding.
    pub fn provider_id(&self) -> &'static str {
        if self.oci_lifecycle.is_some() {
            EXTERNAL_CONTROLLER_OCI_PROVIDER
        } else {
            EXTERNAL_CONTROLLER_PROVIDER
        }
    }

    /// Stable, non-secret identity of this complete protected binding. Status
    /// surfaces may publish the digest, never its host paths or native control
    /// configuration.
    pub fn identity_digest(&self) -> Result<String> {
        let value = serde_json::to_value(self).context("serialize host-runtime identity")?;
        let canonical = lillux::canonical_json(&value).map_err(anyhow::Error::msg)?;
        Ok(format!(
            "sha256:{}",
            lillux::sha256_hex(canonical.as_bytes())
        ))
    }

    /// A supervised claim is placement, not association: refuse unless this
    /// process runs as the bound account inside the exact controller leaf the
    /// host supervisor places it in. Call before any lock, debit or allowance.
    pub fn require_current_process_placed(&self) -> Result<()> {
        // Placement first: for a direct launch it is the precise cause.
        self.process_scopes
            .require_current_process_in_controller(&self.account)
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "supervised route refused for app root {}",
                    self.app_root.display()
                )
            })?;
        self.account.require_current_process()
    }

    pub fn open_process_scope_provider(
        &self,
    ) -> Result<std::sync::Arc<lillux::ProcessScopeProvider>> {
        self.account.require_current_process()?;
        self.validate(&self.app_root)?;
        lillux::ProcessScopeProvider::open(&self.process_scopes)
            .map(std::sync::Arc::new)
            .map_err(anyhow::Error::msg)
    }
}

/// Child-side external authority. The exact document remains descriptor-owned
/// until its bytes and complete node binding have been validated.
pub struct ExternalHostRuntime {
    binding: HostRuntimeBinding,
}

impl ExternalHostRuntime {
    pub fn take_from_environment() -> Result<Option<Self>> {
        let Some(document) =
            InheritedReadonlyDocument::take_from_environment(HOST_RUNTIME_AUTHORITY_FD_ENV)
                .map_err(anyhow::Error::msg)?
        else {
            return Ok(None);
        };
        let bytes = document.read_stable_bounded(MAX_HOST_RUNTIME_DOCUMENT_BYTES)?;
        let binding: HostRuntimeBinding =
            serde_json::from_slice(&bytes).context("parse inherited host-runtime authority")?;
        // The descriptor is intentionally consumed after the stable bounded
        // read. Every durable fact is revalidated against live pinned owners.
        drop(document);
        Ok(Some(Self { binding }))
    }

    pub fn binding(&self) -> &HostRuntimeBinding {
        &self.binding
    }
}

struct ExternalLaunchInputs {
    binding: HostRuntimeBinding,
    app_root: PinnedDirectory,
    executable: lillux::PinnedRegularFile,
    document: InheritedReadonlyDocument,
}

/// Open and validate the administrator-owned launch inputs of an external
/// controller: the binding snapshot, the exact app root and the daemon image.
fn external_launch_inputs(
    binding_path: &Path,
    daemon_executable: &Path,
) -> Result<ExternalLaunchInputs> {
    lillux::require_administrator()?;
    if !binding_path.is_absolute() {
        bail!("external host-runtime binding requires an absolute path");
    }
    let parent = PinnedDirectory::open_owned_hierarchy(
        binding_path
            .parent()
            .context("external host-runtime binding has no parent")?,
        0,
    )?
    .context("external host-runtime binding directory is absent")?;
    let file = parent
        .open_pinned_regular(
            binding_path
                .file_name()
                .context("external host-runtime binding has no filename")?,
            false,
        )?
        .context("external host-runtime binding is absent")?;
    file.require_owner(0)?;
    // Parse and pass the same immutable snapshot. A replacement or mutation of
    // the administrator file can affect a later launch, never split authority
    // between this privileged bootstrap and its unprivileged child.
    let document =
        InheritedReadonlyDocument::from_administrator_file(&file, MAX_HOST_RUNTIME_DOCUMENT_BYTES)?;
    let binding: HostRuntimeBinding =
        serde_json::from_slice(&document.read_stable_bounded(MAX_HOST_RUNTIME_DOCUMENT_BYTES)?)
            .context("parse external host-runtime binding")?;
    let app_root = binding.validate_as_administrator(&binding.app_root)?;

    let executable_parent = PinnedDirectory::open_owned_hierarchy(
        daemon_executable
            .parent()
            .context("external controller daemon image has no parent")?,
        0,
    )?
    .context("external controller daemon image directory is absent")?;
    let executable = executable_parent
        .open_pinned_regular(
            daemon_executable
                .file_name()
                .context("external controller daemon image has no filename")?,
            false,
        )?
        .context("external controller daemon image is absent")?;
    executable.require_owner(0)?;
    executable.require_executable()?;
    Ok(ExternalLaunchInputs {
        binding,
        app_root,
        executable,
        document,
    })
}

/// Privileged external-supervisor entry. The administrator-selected pathname
/// is opened only through a root-owned hierarchy, converted to descriptor
/// authority, and never passed to the unprivileged daemon.
pub fn exec_external_controller(
    binding_path: &Path,
    daemon_executable: &Path,
) -> Result<std::convert::Infallible> {
    let inputs = external_launch_inputs(binding_path, daemon_executable)?;
    let ExternalLaunchInputs {
        binding,
        app_root,
        executable,
        document,
    } = inputs;
    let arguments = binding.daemon_arguments()?;
    match &binding.oci_lifecycle {
        Some(lifecycle) => binding
            .process_scopes
            .exec_prepared_oci_controller_with_inherited_document(
                &binding.account,
                binding.node_resources,
                lifecycle,
                &executable,
                &arguments,
                &app_root,
                &[],
                document,
                HOST_RUNTIME_AUTHORITY_FD_ENV,
            )
            .map_err(anyhow::Error::msg),
        None => binding
            .process_scopes
            .exec_controller_with_inherited_document(
                &binding.account,
                binding.node_resources,
                &executable,
                &arguments,
                &app_root,
                &[],
                document,
                HOST_RUNTIME_AUTHORITY_FD_ENV,
            )
            .map_err(anyhow::Error::msg),
    }
}

/// Test-only: the launch of [`exec_external_controller`] as a prepared command
/// the caller spawns as its own child. The node receives the same inherited
/// binding and the same controller-leaf placement and credential drop; the
/// caller may add the arguments, environment and descriptors the protected
/// entry never carries. Compiled only under `test-support`.
#[cfg(feature = "test-support")]
pub fn spawn_external_controller_command(
    binding_path: &Path,
    daemon_executable: &Path,
) -> Result<std::process::Command> {
    let inputs = external_launch_inputs(binding_path, daemon_executable)?;
    anyhow::ensure!(
        inputs.binding.oci_lifecycle.is_none(),
        "the test controller spawn does not carry an OCI lifecycle"
    );
    let arguments = inputs.binding.daemon_arguments()?;
    inputs
        .binding
        .process_scopes
        .spawn_controller_with_inherited_document(
            &inputs.binding.account,
            inputs.binding.node_resources,
            &inputs.executable,
            &arguments,
            &inputs.app_root,
            inputs.document,
            HOST_RUNTIME_AUTHORITY_FD_ENV,
        )
        .map_err(anyhow::Error::msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding_value() -> serde_json::Value {
        serde_json::json!({
            "schema_version": HOST_RUNTIME_BINDING_SCHEMA_VERSION,
            "app_root": "/node",
            "app_root_identity": {"filesystem": {"device": 1}, "inode": 2},
            "node_fingerprint": "a".repeat(64),
            "account": {"implementation": "unix", "uid": 1000, "gid": 1000},
            "node_resources": {"maximum_memory_bytes": 268435456, "maximum_processes": 64},
            "controller_reserve_bytes": 67108864,
            "process_scopes": {
                "version": 3,
                "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope"}
            },
            "platform_unlock_file": null
        })
    }

    #[test]
    fn uppercase_node_fingerprint_is_refused() {
        let mut value = binding_value();
        value["node_fingerprint"] = serde_json::json!("A".repeat(64));
        let binding: HostRuntimeBinding = serde_json::from_value(value).unwrap();
        let error = binding
            .validate(Path::new("/node"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("host runtime has an invalid node public identity"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
    }

    #[test]
    fn host_runtime_contract_is_closed_and_clean_cut() {
        let binding: HostRuntimeBinding = serde_json::from_value(binding_value()).unwrap();
        assert!(binding.validate(Path::new("/node")).is_err());

        let mut predecessor = binding_value();
        predecessor["schema_version"] = 0.into();
        let predecessor: HostRuntimeBinding = serde_json::from_value(predecessor).unwrap();
        assert!(
            format!(
                "{:#}",
                predecessor.validate(Path::new("/node")).unwrap_err()
            )
            .contains("wrong epoch")
        );

        let mut unknown = binding_value();
        unknown["scope_path"] = "/ambient".into();
        assert!(serde_json::from_value::<HostRuntimeBinding>(unknown).is_err());
    }

    #[test]
    fn host_runtime_identity_covers_the_complete_binding() {
        let first: HostRuntimeBinding = serde_json::from_value(binding_value()).unwrap();
        let mut changed = binding_value();
        changed["app_root_identity"]["inode"] = 3.into();
        let changed: HostRuntimeBinding = serde_json::from_value(changed).unwrap();
        assert_ne!(
            first.identity_digest().unwrap(),
            changed.identity_digest().unwrap()
        );
        assert_eq!(first.identity_digest().unwrap().len(), "sha256:".len() + 64);
    }

    #[test]
    fn node_envelope_is_required_closed_and_part_of_authority_identity() {
        let original = binding_value();
        let first: HostRuntimeBinding = serde_json::from_value(original.clone()).unwrap();
        let mut absent = original.clone();
        absent.as_object_mut().unwrap().remove("node_resources");
        assert!(serde_json::from_value::<HostRuntimeBinding>(absent).is_err());
        let mut unknown = original.clone();
        unknown["node_resources"]["ambient_allowance"] = true.into();
        assert!(serde_json::from_value::<HostRuntimeBinding>(unknown).is_err());
        let mut changed = original;
        changed["node_resources"]["maximum_memory_bytes"] = 536870912_u64.into();
        let changed: HostRuntimeBinding = serde_json::from_value(changed).unwrap();
        assert_ne!(
            first.identity_digest().unwrap(),
            changed.identity_digest().unwrap()
        );
        let mut no_capacity = first.node_resources;
        no_capacity.maximum_memory_bytes = 0;
        assert!(no_capacity.validate().is_err());
        no_capacity = first.node_resources;
        no_capacity.maximum_processes = 0;
        assert!(no_capacity.validate().is_err());
    }

    #[test]
    fn controller_reserve_is_always_written_and_judged_at_load() {
        // The field is required: an absent reserve is a malformed binding,
        // never read as "no reserve".
        let mut absent = binding_value();
        absent
            .as_object_mut()
            .unwrap()
            .remove("controller_reserve_bytes");
        assert!(serde_json::from_value::<HostRuntimeBinding>(absent).is_err());

        let binding: HostRuntimeBinding = serde_json::from_value(binding_value()).unwrap();
        assert_eq!(binding.job_memory_ceiling(), Some(268435456 - 67108864));
        assert!(
            serde_json::to_value(&binding).unwrap()["controller_reserve_bytes"]
                == serde_json::json!(67108864)
        );

        // An edited null on a binding with no OCI lifecycle is refused typed
        // before anything else is read.
        let mut null = binding_value();
        null["controller_reserve_bytes"] = serde_json::Value::Null;
        let null: HostRuntimeBinding = serde_json::from_value(null).unwrap();
        assert_eq!(null.job_memory_ceiling(), None);
        assert!(
            serde_json::to_value(&null).unwrap()["controller_reserve_bytes"].is_null(),
            "null is written explicitly"
        );
        let refused = format!("{:#}", null.validate(Path::new("/node")).unwrap_err());
        assert!(refused.contains(HOST_RUNTIME_RESERVE_ABSENT), "{refused}");

        for reserve in [0_u64, 268435456, 268435457] {
            let mut outside = binding_value();
            outside["controller_reserve_bytes"] = reserve.into();
            let outside: HostRuntimeBinding = serde_json::from_value(outside).unwrap();
            let refused = format!("{:#}", outside.validate(Path::new("/node")).unwrap_err());
            assert!(
                refused.contains("node_resources_reserve_outside_envelope"),
                "{reserve}: {refused}"
            );
        }

        // The reserve is part of the authority identity.
        let mut changed = binding_value();
        changed["controller_reserve_bytes"] = 33554432_u64.into();
        let changed: HostRuntimeBinding = serde_json::from_value(changed).unwrap();
        assert_ne!(
            binding.identity_digest().unwrap(),
            changed.identity_digest().unwrap()
        );
    }

    #[test]
    fn version_three_binding_is_refused() {
        let mut predecessor = binding_value();
        predecessor["schema_version"] = 3.into();
        predecessor
            .as_object_mut()
            .unwrap()
            .remove("platform_unlock_file");
        let predecessor: HostRuntimeBinding = serde_json::from_value(predecessor).unwrap();
        let refused = format!(
            "{:#}",
            predecessor.validate(Path::new("/node")).unwrap_err()
        );
        assert!(refused.contains("wrong epoch"), "{refused}");
    }

    #[test]
    fn a_binding_without_the_platform_unlock_field_is_refused_typed() {
        let mut absent = binding_value();
        absent
            .as_object_mut()
            .unwrap()
            .remove("platform_unlock_file");
        let absent: HostRuntimeBinding = serde_json::from_value(absent).unwrap();
        assert_eq!(
            absent.platform_unlock_file,
            HostRuntimePlatformUnlock::Absent
        );
        let error = absent.validate(Path::new("/node")).unwrap_err();
        let refusal = error
            .downcast_ref::<HostRuntimePlatformUnlockMissing>()
            .unwrap_or_else(|| panic!("not the typed refusal: {error:#}"));
        assert_eq!(
            refusal.code(),
            "host_runtime_binding_platform_unlock_missing"
        );
        // An absent field is never written back as a null.
        assert!(
            serde_json::to_value(&absent)
                .unwrap()
                .get("platform_unlock_file")
                .is_none()
        );
    }

    #[test]
    fn the_platform_unlock_file_reaches_the_daemon_arguments_and_null_starts_locked() {
        let locked: HostRuntimeBinding = serde_json::from_value(binding_value()).unwrap();
        assert_eq!(
            locked.platform_unlock_file,
            HostRuntimePlatformUnlock::Locked
        );
        assert!(
            serde_json::to_value(&locked).unwrap()["platform_unlock_file"].is_null(),
            "null is written explicitly"
        );
        // No source: the daemon gets only its app root and starts locked.
        assert_eq!(locked.daemon_arguments().unwrap(), ["--app-root", "/node"]);

        let mut named = binding_value();
        named["platform_unlock_file"] = "/run/secrets/ryeos-unlock".into();
        let named: HostRuntimeBinding = serde_json::from_value(named).unwrap();
        assert_eq!(
            named.platform_unlock_file.file(),
            Some(Path::new("/run/secrets/ryeos-unlock"))
        );
        assert_eq!(
            named.daemon_arguments().unwrap(),
            [
                "--app-root",
                "/node",
                "--platform-unlock-file",
                "/run/secrets/ryeos-unlock"
            ]
        );
        assert_eq!(
            serde_json::to_value(&named).unwrap()["platform_unlock_file"],
            "/run/secrets/ryeos-unlock"
        );
        // The source is part of the authority identity.
        assert_ne!(
            locked.identity_digest().unwrap(),
            named.identity_digest().unwrap()
        );
    }

    #[cfg(unix)]
    fn binding_for_directory(path: &Path, uid: u32, gid: u32) -> HostRuntimeBinding {
        let directory = PinnedDirectory::open(path).unwrap().unwrap();
        serde_json::from_value(serde_json::json!({
            "schema_version": HOST_RUNTIME_BINDING_SCHEMA_VERSION,
            "app_root": path,
            "app_root_identity": directory.identity().unwrap(),
            "node_fingerprint": "a".repeat(64),
            "account": {"implementation": "unix", "uid": uid, "gid": gid},
            "node_resources": {"maximum_memory_bytes": 268435456, "maximum_processes": 64},
            "controller_reserve_bytes": 67108864,
            "process_scopes": {
                "version": 3,
                "backend": {"implementation": "linux_cgroup_v2", "parent": "/scope"}
            },
            "platform_unlock_file": null
        }))
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn replaced_app_root_is_not_the_bound_runtime_generation() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("node");
        std::fs::create_dir(&root).unwrap();
        let (uid, gid) = lillux::path_owner_ids(&root).unwrap();
        let binding = binding_for_directory(&root, uid, gid);
        std::fs::rename(&root, parent.path().join("old-node")).unwrap();
        std::fs::create_dir(&root).unwrap();
        let error = binding.validate(&root).unwrap_err();
        assert!(format!("{error:#}").contains("app root has been replaced"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_process_on_an_associated_root_is_not_supervised() {
        // This test process stands in for a directly launched daemon: it is
        // the bound account, but no host supervisor placed it.
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("node");
        std::fs::create_dir(&root).unwrap();
        let (uid, gid) = lillux::path_owner_ids(&root).unwrap();
        let mut binding = binding_for_directory(&root, uid, gid);
        binding.process_scopes = serde_json::from_value(serde_json::json!({
            "version": 3,
            "backend": {
                "implementation": "linux_cgroup_v2",
                "parent": "/sys/fs/cgroup/lillux-host-services/ryeos-direct-fixture"
            }
        }))
        .unwrap();
        let error = format!(
            "{:#}",
            binding.require_current_process_placed().unwrap_err()
        );
        assert!(error.contains("supervised route refused"), "{error}");
        assert!(error.contains("ryeos-direct-fixture/controller"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn rootless_uid_mapping_mismatch_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("node");
        std::fs::create_dir(&root).unwrap();
        let (uid, gid) = lillux::path_owner_ids(&root).unwrap();
        let binding = binding_for_directory(&root, uid.wrapping_add(1), gid);
        let error = binding.validate(&root).unwrap_err();
        assert!(format!("{error:#}").contains("owner"));
    }
}
