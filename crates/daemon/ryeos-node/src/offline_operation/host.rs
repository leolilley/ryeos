//! What the process applying offline operations supplies to their handlers.
//!
//! Handlers never read the process environment. Anything that depends on how
//! this process was started or built arrives here, from the caller that owns
//! that knowledge: the daemon's startup, or the command-line tool.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use ryeos_app::execution_history_reset::{
    ExecutionHistoryResetProgress, ExecutionHistoryResetReport,
    ExecutionHistoryScratchRepairReport, SchedulerHistoryResetParticipant,
};
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::state_lock::StateLock;
use serde_json::Value;

/// The immutable image tree a policy replacement is seeded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSeed {
    /// Root of the seed tree (it holds the bundle directories and the
    /// publisher-signed init profiles).
    pub root: PathBuf,
    /// Digest of the substrate image this process runs, `sha256:<hex>`.
    pub substrate_image_digest: String,
}

/// A handler's report in its own type, for a host that renders it.
pub enum TypedReport<'a> {
    ExecutionHistoryReset(&'a ExecutionHistoryResetReport),
    ExecutionHistoryScratch(&'a ExecutionHistoryScratchRepairReport),
    /// What the schema cut did to pre-cut native-capacity records.
    NativeCapacityCut(&'a crate::native_capacity::NativeCapacityCutReport),
    ReplayIndexes(&'a ryeos_state::operational::ReplayIndexResetReport),
}

/// What `node.remote.pin` asks the host to write: the remote's descriptor,
/// pinned under `name` in the node's own remotes file without contacting it.
pub struct RemotePin<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    /// Signs the pin record.
    pub node: &'a NodeIdentity,
    pub name: &'a str,
    /// The signed descriptor bytes, digest-verified.
    pub descriptor: &'a [u8],
}

/// What `node.registry.pin` asks the host to write: a node-signed registry pin
/// record under `name`, without contacting the registry.
pub struct RegistryPinWrite<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    /// Signs the pin record.
    pub node: &'a NodeIdentity,
    pub name: &'a str,
    pub url: &'a str,
    pub node_fingerprint: &'a str,
}

/// What `node.registry.unpin` asks the host to remove: the registry pin record
/// under `name`.
pub struct RegistryUnpin<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    pub name: &'a str,
}

/// What `node.bundle.replace` asks the host to do: install the bundle the
/// archive holds under `name`, replacing the installed one, with the same
/// verification a local `bundle install --replace` makes.
pub struct BundleReplace<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    pub node: &'a NodeIdentity,
    pub name: &'a str,
    /// A gzip-compressed tar of the bundle tree, digest-verified.
    pub archive: &'a [u8],
    pub preserve_runtime_artifacts: bool,
    /// Who installs, judged before the copy and admitted by the install.
    pub admission: crate::bundle_install::InstallAdmission<'a>,
    /// What the registration reseal is signed under: the request's.
    pub signer: crate::apply_authority::DocumentSigner<'a>,
}

/// What `node.bundle.apply-staged` asks the host to do: install the staged
/// bundle by the same path a local `bundle install` takes, verifying the tree
/// digest on the install's own copy.
pub struct StagedBundleApply<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    pub node: &'a NodeIdentity,
    /// The stage, its record verified under the node's key. Only its bundle
    /// name and tree digest are used, and the install re-derives both from
    /// the bytes.
    pub staged: &'a crate::bundle_staging::StagedBundle,
    /// The evidence bytes that were verified against the record's digests. An
    /// audit of the evidence reads these and never the evidence files.
    pub evidence: &'a std::collections::BTreeMap<String, Vec<u8>>,
    /// What to do when a bundle of that name is installed.
    pub replace: StageReplace,
    /// Who installs, judged before the copy and admitted by the install.
    pub admission: crate::bundle_install::InstallAdmission<'a>,
    /// What the registration reseal is signed under: the request's.
    pub signer: crate::apply_authority::DocumentSigner<'a>,
}

/// What an apply of a staged bundle does about an installed bundle of the
/// same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageReplace {
    /// The name must not be installed; an installed name is refused.
    No,
    /// Install over an installed bundle of that name that no publication lane
    /// holds. A laned bundle is never replaced this way.
    Over,
    /// Replace an installed publication-lane bundle with a newer publication
    /// of the same name, under the update rules. The lane and its marker stay;
    /// the marker is rewritten from the stage. `allow_rollback` lifts only the
    /// version order of those rules.
    LaneUpdate { allow_rollback: bool },
}

impl StageReplace {
    /// Whether an installed bundle of the name is replaced at all.
    pub fn replaces(self) -> bool {
        !matches!(self, Self::No)
    }
}

/// What `node.bundle-set.update` asks the host to prepare: the exact
/// transaction input for installing the staged set, with the node-signed
/// successor completion built and kept in it. The set check against the
/// request's expected set is the host's, before any receipt.
pub struct BundleSetUpdatePrepare<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    pub node: &'a NodeIdentity,
    /// The request as the person signed it.
    pub request: &'a crate::offline_operation::contract::SignedRequest,
    pub request_digest: &'a str,
    /// The public key the request verified under, tagged.
    pub signer_public_key: &'a str,
    /// Where the signer's grant digest stands in the authority log.
    pub grant_position: crate::init::update_proof::GrantPosition,
    pub arguments: &'a crate::offline_operation::bundle_set_update_op::BundleSetUpdateArguments,
    /// The stage, its record verified under the node's key.
    pub stage: &'a crate::bundle_set_update_stage::BundleSetUpdateStage,
}

pub trait OfflineHost {
    /// The image seed this process was started with, if any. Policy
    /// replacement refuses without one.
    fn image_seed(&self) -> Option<ImageSeed>;

    /// The scheduler's part in an execution-history reset: `Some` when the
    /// node's installed composition selects the scheduler, `None` when it
    /// does not, and an error when that cannot be decided or this build
    /// cannot run the scheduler the composition selects.
    fn scheduler_history_participant(
        &self,
        app_root: &Path,
    ) -> Result<Option<Box<dyn SchedulerHistoryResetParticipant>>>;

    /// Called as an execution-history reset advances. Interactive callers
    /// render it; the default ignores it.
    fn observe_execution_history_reset(&self, _event: &ExecutionHistoryResetProgress) {}

    /// Called with a handler's report before it is recorded as JSON. The
    /// receipt carries only the JSON; an interactive host that renders the
    /// typed report keeps it from here.
    fn observe_report(&self, _report: TypedReport<'_>) {}

    /// Whether this host is the daemon's own startup, which composes the node's
    /// full configuration and so can apply an operation marked
    /// `daemon_start_only`. Every other host leaves such a request queued, not
    /// counted against its attempts, for the daemon's start.
    fn applies_daemon_start_only(&self) -> bool {
        false
    }

    /// Pin a remote from its descriptor. The remotes file and its schema
    /// belong to a crate above this one, so the host that has it does the
    /// write; a host without it refuses.
    fn pin_remote(&self, _request: RemotePin<'_>) -> Result<Value> {
        bail!("this process cannot pin remotes; the operation is applied when the daemon starts")
    }

    /// Pin a registry. The pin record and its schema belong to a crate above
    /// this one, so the host that has it does the write; a host without it
    /// refuses.
    fn pin_registry(&self, _request: RegistryPinWrite<'_>) -> Result<Value> {
        bail!("this process cannot pin registries; the operation is applied when the daemon starts")
    }

    /// Remove a registry pin, under the same rule as [`Self::pin_registry`].
    fn unpin_registry(&self, _request: RegistryUnpin<'_>) -> Result<Value> {
        bail!(
            "this process cannot unpin registries; the operation is applied when the daemon starts"
        )
    }

    /// Replace a bundle from an archive. Verification needs the node's full
    /// configuration composed as the daemon composes it, so only the daemon's
    /// startup can do it; every other host refuses.
    fn replace_bundle(&self, _request: BundleReplace<'_>) -> Result<Value> {
        bail!(
            "this process cannot replace bundles; the operation is applied when the daemon starts"
        )
    }

    /// Install a staged bundle. Like [`OfflineHost::replace_bundle`] it needs
    /// the node's full configuration composed as the daemon composes it, so
    /// only the daemon's startup can do it. A refusal is an
    /// [`crate::bundle_staging::apply::ApplyRefusal`] in the error chain; any
    /// other error is a fault of the environment.
    fn apply_staged_bundle(&self, _request: StagedBundleApply<'_>) -> Result<Value> {
        bail!(
            "this process cannot apply staged bundles; the operation is applied when the daemon starts"
        )
    }

    /// Build the transaction input for a bundle set update, or refuse with a
    /// `HandlerRefusal`. Only the daemon can compose the node's
    /// configuration, so a process without it cannot prepare one.
    fn prepare_bundle_set_update(
        &self,
        _request: BundleSetUpdatePrepare<'_>,
    ) -> Result<ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest> {
        bail!(
            "this process cannot prepare bundle set updates; the operation is applied when the daemon starts"
        )
    }
}

/// A host with no image seed and no scheduler: enough for every operation
/// whose handler needs neither.
#[derive(Debug, Default, Clone, Copy)]
pub struct BareHost;

impl OfflineHost for BareHost {
    fn image_seed(&self) -> Option<ImageSeed> {
        None
    }

    fn scheduler_history_participant(
        &self,
        _app_root: &Path,
    ) -> Result<Option<Box<dyn SchedulerHistoryResetParticipant>>> {
        Ok(None)
    }
}
