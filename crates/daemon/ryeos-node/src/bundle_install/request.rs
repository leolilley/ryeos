use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Result, bail};

use ryeos_engine::trust::TrustStore;

/// What admission needs to check a bundle that arrived through a publication:
/// its lane marker, this node's kinds, and what the node's `publication_lane`
/// policy admits for it.
pub struct LaneAdmission<'a> {
    pub marker: &'a ryeos_engine::trust::BundleLane,
    pub kinds: &'a ryeos_engine::kind_registry::KindRegistry,
    pub grants: ryeos_bundle::lane::LaneGrants,
}

/// The lane an install registers its bundle in: the marker the node signs into
/// the registration, and what the policy admits for the bundle.
#[derive(Debug, Clone)]
pub struct LaneInstall {
    pub marker: ryeos_engine::trust::BundleLane,
    pub grants: ryeos_bundle::lane::LaneGrants,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Bundle name; becomes the install directory name.
    pub name: String,
    /// Source directory to copy from.
    pub source_path: PathBuf,
    /// Replace an existing installed bundle after preflight verification.
    #[serde(default)]
    pub replace: bool,
    /// Preserve installed runtime artifacts when replacing from a sparse source.
    ///
    /// This keeps `.ryeos/bin`, `.ryeos/objects`, and `.ryeos/refs` from the existing
    /// installation when the replacement source does not provide them. Source
    /// files always win when present.
    #[serde(default)]
    pub preserve_runtime_artifacts: bool,
    /// Installed bindings (`<section>/<id>`) the replacement may leave
    /// pinning artifacts it removes. A replacement that strands any other
    /// binding is refused with `replacement_strands_bindings`; naming one it
    /// does not strand is refused with `invalidated_binding_not_stranded`.
    #[serde(default)]
    pub invalidate_bindings: Vec<ryeos_app::node_config::coherence::BindingRef>,
    /// Schedules the install registers under the installer, each a
    /// `scheduler/register` request. The service handler judges every one
    /// before the install starts and hands the signed sources to the install
    /// as [`InstallAdmission::schedules`]; they are never read from the
    /// bundle's own files.
    #[serde(default)]
    pub schedules: Vec<serde_json::Value>,
    /// The operator key the install acts with, when it is kept off the node's
    /// volume (`--operator-key`); absent, the key on the volume. The
    /// registration reseal is signed with it, judged on this node.
    #[serde(default)]
    pub operator_key: Option<PathBuf>,
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("invalid bundle name '{}': must be 1–64 characters", name);
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        bail!(
            "invalid bundle name '{}': must contain only lowercase letters, digits, underscore, or hyphen",
            name
        );
    }
    ryeos_app::admission_events::refuse_reserved_bundle_id(name).map_err(anyhow::Error::new)?;

    Ok(())
}

/// Who installs, and how the install's own act is admitted. The installer is
/// judged from the source tree before any byte is copied, and the node's
/// admission record for the bundle is written as that installer's act once the
/// install is registered, so no entry admits a bundle on its own.
pub struct InstallAdmission<'a> {
    pub installer: &'a ryeos_node_runtime::bundle_admission::Installer,
    pub policy: &'a ryeos_node_runtime::bundle_admission::CommandRegistrationPolicy,
    /// The log's retention, when the node's policy declares one.
    pub retention: Option<&'a ryeos_node_runtime::authority_log::trim::Retention>,
    /// How the act is admitted: by the service gate already, or by the
    /// grant of the signer of a stopped-node operation.
    pub admission: AdmissionMode<'a>,
    /// The schedule sources the request's `schedules` judged to, written by
    /// the install's act with its record. `None` when no handler judged
    /// them: an install whose request carries schedules then refuses.
    pub schedules: Option<&'a [ryeos_node_runtime::bundle_admission::ScheduleSource]>,
}

/// How the installer's act is admitted by the act applier.
pub enum AdmissionMode<'a> {
    /// The one service gate judged the caller before the handler ran.
    Gated,
    /// The signer of a stopped-node operation, judged by the one check on its
    /// grant for the operation's exact scope.
    Offline {
        authorized_keys_dir: &'a Path,
        node: &'a ryeos_node_runtime::identity::NodeIdentity,
        grant: &'a ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant,
        scope: &'a str,
        local_socket: bool,
    },
}

impl AdmissionMode<'_> {
    pub fn to_admission(&self) -> ryeos_node_runtime::act_applier::Admission<'_> {
        match self {
            Self::Gated => ryeos_node_runtime::act_applier::Admission::Gated,
            Self::Offline {
                authorized_keys_dir,
                node,
                grant,
                scope,
                local_socket,
            } => ryeos_node_runtime::act_applier::Admission::Offline {
                authorized_keys_dir,
                node,
                grant,
                scope,
                local_socket: *local_socket,
            },
        }
    }
}

/// What a bundle install acts under. The live or standalone service takes it
/// from its state; the daemon's startup, applying a signed
/// `node.bundle.replace`, composes it from the stopped node's configuration.
pub struct InstallAuthority<'a> {
    pub app_root: &'a Path,
    /// The node's signing key, which signs the bundle registration.
    pub node_signing_key: &'a lillux::crypto::Ed25519SigningKey,
    pub node_trust_store: &'a TrustStore,
    /// The node's kind registry, which the lane audit reads activations from.
    pub kinds: &'a ryeos_engine::kind_registry::KindRegistry,
    pub prospective_validator: &'a ryeos_app::prospective_admission::ProspectiveNodeConfigValidator,
    pub isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    /// The state lock the registration reseal is published under.
    pub state_lock: &'a ryeos_node_runtime::state_lock::StateLockLease,
    /// Who the registration reseal names as making the change: the acting
    /// holder's own judged key, or the node key under the signed offline
    /// request that asked for it.
    pub completion_signer: crate::apply_authority::DocumentSigner<'a>,
    /// Called whenever a new bundle generation may be visible, so a process
    /// that caches engines drops them.
    pub generation_changed: &'a dyn Fn(&str),
    pub admission: InstallAdmission<'a>,
}

/// The bundle is installed and the request did not say to replace it. Typed
/// so the staged-apply path can report it as its own closed refusal while the
/// command-line install keeps its plain message.
#[derive(Debug)]
pub struct BundleAlreadyInstalledError {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
}

impl BundleAlreadyInstalledError {
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl std::fmt::Display for BundleAlreadyInstalledError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "bundle '{}' already installed at {}; use --replace to update it from source",
            self.name,
            self.path.display()
        )
    }
}

impl std::error::Error for BundleAlreadyInstalledError {}

/// Extra checks an install runs on its own copy of the bundle, beyond node
/// admission. Each runs on the bytes the install itself holds, never on the
/// source, so what is checked is what is activated.
pub struct InstallChecks<'a> {
    /// On the completed staging copy (`.<name>.staging`), before admission.
    pub staged: &'a dyn Fn(&Path) -> Result<()>,
    /// On the tree after it is moved into place, before the registration is
    /// committed. A refusal here is undone through the install journal: the
    /// moved tree is put back and the journal is abandoned, so the node is as
    /// it was and a registered bundle is never removed.
    pub activated: &'a dyn Fn(&Path) -> Result<()>,
    /// On the installed tree when a rerun finds an interrupted install that
    /// reconciliation completed. The registration set is already sealed; a
    /// refusal here leaves the completed install in place and sealed.
    pub converged: &'a dyn Fn(&Path) -> Result<()>,
    /// Maps a failure of node admission of the staging copy to the error this
    /// install reports.
    pub admission_error: &'a dyn Fn(anyhow::Error) -> anyhow::Error,
    /// The lane the bundle is registered in, with what admits it. `None` is a
    /// native install.
    pub lane: Option<LaneInstall>,
    /// Replace the installed publication-lane bundle of the name with this
    /// laned install, under the update rules (see [`super::lane_update`]).
    /// Needs `lane`, and the request's `replace`.
    pub update: Option<LaneUpdate>,
}

/// How a laned install replaces an installed publication-lane bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneUpdate {
    /// Let the version order below the installed one. It lifts that check
    /// alone.
    pub allow_rollback: bool,
}

pub fn no_check(_: &Path) -> Result<()> {
    Ok(())
}

pub fn keep_error(error: anyhow::Error) -> anyhow::Error {
    error
}

impl InstallChecks<'static> {
    /// No extra check: the command-line install and archive replacement.
    pub fn none() -> Self {
        Self {
            staged: &no_check,
            activated: &no_check,
            converged: &no_check,
            admission_error: &keep_error,
            lane: None,
            update: None,
        }
    }
}

/// What an install needs, with node admission and the registration reseal
/// supplied as functions so the install's own steps can be exercised without
/// a composed node.
pub struct InstallEnv<'a> {
    pub app_root: &'a Path,
    pub node_signing_key: &'a lillux::crypto::Ed25519SigningKey,
    pub generation_changed: &'a dyn Fn(&str),
    /// Admit the completed staging copy; returns the bindings it invalidates.
    pub admit:
        &'a dyn Fn(&Path, bool) -> Result<Vec<ryeos_app::node_config::coherence::BindingRef>>,
    /// Refuse replacing the named bundle: always when its registration is in
    /// a lane, and, when the install is itself laned (the flag), also when a
    /// native install registered it. Runs under the registry lock, where the
    /// installed set is read.
    pub refuse_replace: &'a dyn Fn(&str, bool) -> Result<()>,
    /// Refuse an admitted staging copy (the path) that would leave a native
    /// bundle requiring a publication-lane one; the flag is whether the
    /// install is laned. Runs under the registry lock.
    pub refuse_lane_requirement: &'a dyn Fn(&Path, bool) -> Result<()>,
    /// Judge replacing the installed publication-lane bundle of the named
    /// bundle with the laned install (the marker it would register), where
    /// the flag is whether the version order may be lifted. Runs under the
    /// registry lock, against the marker as it stands then.
    pub refuse_update: &'a dyn Fn(&str, &LaneInstall, bool) -> Result<()>,
    /// Reseal the init completion over the changed registration set.
    pub seal: &'a dyn Fn() -> Result<()>,
}
