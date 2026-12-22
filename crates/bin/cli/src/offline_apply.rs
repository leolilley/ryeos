//! The command line's side of signed offline operations.
//!
//! The lifecycle commands that change a stopped node are request builders:
//! each turns its flags into an operation, arguments and inputs, and hands
//! them to the same library the daemon applies at startup. The library signs
//! the request with the local operator key on this node's volume, checks it
//! with the same envelope and preconditions, runs the same handler under the
//! node's state lock, and leaves the same node-signed receipt in the ledger.
//! What remains here is the host the handlers ask questions of, and the
//! rendering of what they report.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ryeos_app::execution_history_reset::{
    ExecutionHistoryResetProgress as ResetEvent, ExecutionHistoryResetReport,
    ExecutionHistoryScratchRepairReport, SchedulerHistoryResetParticipant,
};
use ryeos_node::offline_operation::{
    ImageSeed, LocalApplied, LocalDraft, OfflineHost, TypedReport, apply_local_judged,
};
use serde_json::Value;

/// The reports a command renders in their own types.
#[derive(Default)]
pub struct Captured {
    pub execution_history: Option<ExecutionHistoryResetReport>,
    pub scratch: Option<ExecutionHistoryScratchRepairReport>,
    pub replay_indexes: Option<ryeos_state::operational::ReplayIndexResetReport>,
    pub native_capacity_cut: Option<ryeos_node::native_capacity::NativeCapacityCutReport>,
}

pub struct CliHost {
    image: Option<ImageSeed>,
    progress: RefCell<Option<crate::tty::ExecutionHistoryResetProgress>>,
    captured: RefCell<Captured>,
}

impl CliHost {
    pub fn new() -> Self {
        Self {
            image: None,
            progress: RefCell::new(None),
            captured: RefCell::new(Captured::default()),
        }
    }

    pub fn with_image_seed(mut self, root: PathBuf, substrate_image_digest: String) -> Self {
        self.image = Some(ImageSeed {
            root,
            substrate_image_digest,
        });
        self
    }

    pub fn with_progress(
        self,
        progress: Option<crate::tty::ExecutionHistoryResetProgress>,
    ) -> Self {
        *self.progress.borrow_mut() = progress;
        self
    }

    /// End the live progress line, if one was drawn.
    pub fn finish_progress(&self) -> Result<()> {
        if let Some(progress) = self.progress.borrow_mut().take() {
            progress.finish()?;
        }
        Ok(())
    }

    pub fn take_captured(&self) -> Captured {
        std::mem::take(&mut *self.captured.borrow_mut())
    }

    /// Apply one operation to the local stopped node.
    pub fn apply(
        &self,
        app_root: &Path,
        operation: &str,
        arguments: Value,
        inputs: BTreeMap<String, Vec<u8>>,
        expected_result: BTreeMap<String, String>,
    ) -> Result<LocalApplied> {
        // Every local offline operation (policy apply, trust pin and retire,
        // resets and the rest) changes a stopped node's files, so none runs
        // between the steps of an upgrade apply by another process.
        ryeos_node::upgrade_lock::refuse_if_upgrade_in_progress(app_root)?;
        let key_path = crate::transport::signing::client_signing_key_path(app_root)?;
        let signer = lillux::crypto::load_signing_key(&key_path)
            .with_context(|| format!("load the signing key {}", key_path.display()))?;
        self.apply_signed(
            app_root,
            &signer,
            operation,
            arguments,
            inputs,
            expected_result,
        )
    }

    /// Apply one operation signed by `signer`. The node judges the signer: a
    /// key it holds no grant for is refused before any file changes.
    pub(crate) fn apply_signed(
        &self,
        app_root: &Path,
        signer: &lillux::crypto::Ed25519SigningKey,
        operation: &str,
        arguments: Value,
        inputs: BTreeMap<String, Vec<u8>>,
        expected_result: BTreeMap<String, String>,
    ) -> Result<LocalApplied> {
        self.apply_signed_judged(
            app_root,
            signer,
            operation,
            arguments,
            inputs,
            expected_result,
            &mut |_| Ok(()),
        )
    }

    /// As `apply_signed`, running `after_judged` once the node has judged the
    /// request ready and before it applies it. A refused request never runs it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_signed_judged(
        &self,
        app_root: &Path,
        signer: &lillux::crypto::Ed25519SigningKey,
        operation: &str,
        arguments: Value,
        inputs: BTreeMap<String, Vec<u8>>,
        expected_result: BTreeMap<String, String>,
        after_judged: &mut dyn FnMut(&ryeos_node_runtime::state_lock::StateLock) -> Result<()>,
    ) -> Result<LocalApplied> {
        apply_local_judged(
            app_root,
            self,
            signer,
            LocalDraft {
                operation: operation.to_owned(),
                arguments,
                inputs,
                expected_result,
            },
            &ryeos_node::offline_operation::ApplyOptions::default(),
            after_judged,
        )
        .with_context(|| format!("offline operation {operation}"))
    }
}

impl Default for CliHost {
    fn default() -> Self {
        Self::new()
    }
}

/// The scheduler's part in an execution-history reset, decided by the node's
/// installed composition as the daemon decides it.
pub fn scheduler_participant(
    app_root: &Path,
) -> Result<Option<Box<dyn SchedulerHistoryResetParticipant>>> {
    let selected = ryeos_api::scheduler_selection::scheduler_selected_for_app_root(
        app_root,
        cfg!(feature = "scheduling"),
    )
    .context("derive scheduler selection from the installed composition")?;
    #[cfg(feature = "scheduling")]
    {
        Ok(selected.then(|| {
            Box::new(ryeos_scheduler_service::SchedulerHistoryReset::new())
                as Box<dyn SchedulerHistoryResetParticipant>
        }))
    }
    #[cfg(not(feature = "scheduling"))]
    {
        // A build without the scheduler already refused a composition that
        // selects it, so there is no participant to take part.
        let _ = selected;
        Ok(None)
    }
}

impl OfflineHost for CliHost {
    fn image_seed(&self) -> Option<ImageSeed> {
        self.image.clone()
    }

    fn scheduler_history_participant(
        &self,
        app_root: &Path,
    ) -> Result<Option<Box<dyn SchedulerHistoryResetParticipant>>> {
        scheduler_participant(app_root)
    }

    fn observe_execution_history_reset(&self, event: &ResetEvent) {
        if let Some(progress) = self.progress.borrow_mut().as_mut() {
            progress.observe(event);
        }
    }

    fn observe_report(&self, report: TypedReport<'_>) {
        let mut captured = self.captured.borrow_mut();
        match report {
            TypedReport::ExecutionHistoryReset(report) => {
                captured.execution_history = Some(report.clone());
            }
            TypedReport::ExecutionHistoryScratch(report) => {
                captured.scratch = Some(report.clone());
            }
            TypedReport::ReplayIndexes(report) => captured.replay_indexes = Some(*report),
            TypedReport::NativeCapacityCut(report) => captured.native_capacity_cut = Some(*report),
        }
    }

    fn pin_remote(&self, request: ryeos_node::offline_operation::RemotePin<'_>) -> Result<Value> {
        request
            .state_lock
            .ensure_protects_app_root(request.app_root)?;
        let text =
            std::str::from_utf8(request.descriptor).context("the descriptor is not UTF-8")?;
        ryeos_api::remote::config::pin_remote(
            request.app_root,
            request.node.signing_key(),
            request.name,
            text,
            None,
        )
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
}

/// A string field of a handler's JSON result.
pub fn text<'a>(result: &'a Value, key: &str) -> Option<&'a str> {
    result.get(key).and_then(Value::as_str)
}

/// Read a bounded input file for an operation, refusing links.
pub fn read_input(path: &Path, what: &str, max_bytes: u64) -> Result<Vec<u8>> {
    lillux::read_regular_file_bounded_no_follow(path, max_bytes)
        .with_context(|| format!("read {what} {}", path.display()))
}
