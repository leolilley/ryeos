//! Serialized protected-supervisor application loop.
//!
//! The production launcher client is an authenticated inherited duplex peer;
//! this owner never contains `NativeExternalCandidate` itself. Every method
//! crosses the guest journal's SQLite writer gate around exactly one bounded
//! launcher request and waits for the exact durable-finish acknowledgement
//! before permitting a later action.

use anyhow::{Context as _, Result, ensure};
use ryeos_external_execution_contract::ExternalExecutionMode;
use ryeos_state::external_execution::export::CandidateExportSource;
use ryeos_state::external_execution::guest_journal::{
    DurableNativeCandidateCapture, GuestApplicationClaim, GuestApplicationToken,
    GuestProtocolApplication, GuestTerminalApplicationClaim, LiveGuestJournal,
    RevocationAppendOutcome,
};
use ryeos_state::external_execution::{
    AuthenticatedExecutionFrame, ChannelDirection, ExecutionChannelPayload,
    ExternalCommandOutputStream, ExternalCommandTermination,
};
use ryeos_state::{
    DurableCasPublicationKey, DurableExternalCandidateReceipt, PinnedStateAuthority,
};

/// Narrow live-launcher capability. Implementations must represent one exact
/// already-bound occurrence; reconnecting or recreating a launcher is not an
/// implementation of this trait.
pub trait ExternalCandidateLauncherClient {
    fn release(&mut self, frame: &AuthenticatedExecutionFrame) -> Result<()>;
    fn poll_applied_launch(&mut self) -> Result<Option<lillux::LinuxSandboxAppliedLaunchReceipt>>;
    fn apply_protocol_chunk(&mut self, frame: &AuthenticatedExecutionFrame) -> Result<usize>;
    /// Close the candidate's protocol stdin after every earlier protocol frame
    /// is applied. The candidate stays running; its stdout EOF is observed
    /// separately through `poll_execution_output`.
    fn close_protocol_input(&mut self, frame: &AuthenticatedExecutionFrame) -> Result<()>;
    fn cancel(&mut self, frame: &AuthenticatedExecutionFrame) -> Result<()>;
    fn complete_qualification(
        &mut self,
        frame: &AuthenticatedExecutionFrame,
    ) -> Result<crate::backends::linux::NativeQualificationCompletion>;
    fn capture(
        &mut self,
        frame: &AuthenticatedExecutionFrame,
    ) -> Result<DurableNativeCandidateCapture>;
    fn acknowledge_finish(&mut self, frame_digest: &str) -> Result<()>;
    /// Read one bounded execution observation. Idle is non-terminal; session
    /// EOF and actual direct-command termination remain distinct authorities.
    fn poll_execution_output(&mut self) -> Result<CandidateExecutionOutput>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateExecutionOutput {
    Bytes(Vec<u8>),
    Idle,
    Closed,
    CommandOutput {
        stream: ExternalCommandOutputStream,
        offset: u64,
        bytes: Vec<u8>,
    },
    CommandTerminated {
        observation: ExternalCommandTermination,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorApplicationOutcome {
    Applied,
    Partial,
    FinishReconciled,
    ClaimedUnknown,
    Revoked,
    RevokedAwaitingCleanup,
}

pub struct SupervisorCaptureOutcome {
    pub receipt: DurableExternalCandidateReceipt,
    pub sealed_frame: String,
}

/// What a supervisor running on a leased guest binds into its Ready and
/// reports right after it. The host observation is taken once, so the boot
/// named by Ready and the boot the capability report was measured on cannot
/// differ.
pub struct LeaseReadyPlan {
    verified_input_digests: Vec<String>,
    network_inputs: Vec<ryeos_state::external_execution::ObservedNetworkInput>,
    host: lillux::process_control::HostFacts,
}

impl LeaseReadyPlan {
    /// Observe this host now. `verified_input_digests` are the activation
    /// inputs the supervisor verified, in the order the owner delivered them.
    /// `network_inputs` are the network inputs the supervisor measured in its
    /// own namespace at boot.
    pub fn observe(
        verified_input_digests: Vec<String>,
        network_inputs: Vec<ryeos_state::external_execution::ObservedNetworkInput>,
    ) -> Result<Self> {
        ensure!(
            !verified_input_digests.is_empty(),
            "a leased guest Ready names at least one verified activation input"
        );
        let host = lillux::process_control::HostFacts::observe(0, std::path::Path::new("/"));
        ensure!(
            !host.boot_id.is_empty(),
            "the host boot identity could not be observed"
        );
        Ok(Self {
            verified_input_digests,
            network_inputs,
            host,
        })
    }
}

pub struct SerializedExternalCandidateSupervisor<L> {
    journal: LiveGuestJournal,
    launcher: L,
    lease_ready: Option<LeaseReadyPlan>,
    pending_protocol: Option<GuestApplicationToken>,
    pending_execution_output: Option<CandidateExecutionOutput>,
    execution_output_closed: bool,
}

impl<L: ExternalCandidateLauncherClient> SerializedExternalCandidateSupervisor<L> {
    pub fn new(journal: LiveGuestJournal, launcher: L) -> Self {
        Self {
            journal,
            launcher,
            lease_ready: None,
            pending_protocol: None,
            pending_execution_output: None,
            execution_output_closed: false,
        }
    }

    pub fn journal(&self) -> &LiveGuestJournal {
        &self.journal
    }

    /// Run on a leased guest: Ready names the boot and the verified inputs,
    /// and a capability report follows it. Must be set before Ready is
    /// published.
    pub fn with_lease_ready(mut self, plan: LeaseReadyPlan) -> Self {
        self.lease_ready = Some(plan);
        self
    }

    pub fn is_lease_ready(&self) -> bool {
        self.lease_ready.is_some()
    }

    /// Join one native point read to the protected occurrence journal. `false`
    /// means the exact child has not reached its pre-exec receipt boundary;
    /// neither pending nor local success is a controller-visible claim.
    pub fn poll_applied_runtime(&mut self, occurrence_digest: &str) -> Result<bool> {
        let Some(receipt) = self.launcher.poll_applied_launch()? else {
            return Ok(false);
        };
        self.journal
            .record_applied_runtime(occurrence_digest, &receipt)?;
        Ok(true)
    }

    pub fn ensure_runtime_applied_frame(
        &self,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> Result<Option<AuthenticatedExecutionFrame>> {
        self.journal.ensure_runtime_applied_frame(signing_key)
    }

    /// Retain a controller-authored acknowledgement without inventing an
    /// executable application for it. The shared journal reconciles the exact
    /// supervisor frame state named by the signed payload.
    pub fn record_owner_acknowledgement(&self, wire: &[u8]) -> Result<bool> {
        let verified = ryeos_state::external_execution::SignedExecutionFrame::decode_and_verify_in_guest_window(
            wire,
            self.journal.binding(),
            self.journal.window(),
        )?;
        ensure!(
            verified.frame().direction == ChannelDirection::OwnerToSupervisor
                && matches!(
                    verified.frame().payload,
                    ExecutionChannelPayload::Acknowledge { .. }
                ),
            "supervisor acknowledgement ingress requires an owner acknowledgement"
        );
        self.journal.record_owner_acknowledgement(wire)
    }

    pub fn ensure_supervisor_acknowledgement(
        &self,
        signing_key: &lillux::crypto::Ed25519SigningKey,
        peer_sequence: u64,
        peer_digest: &str,
    ) -> Result<Option<AuthenticatedExecutionFrame>> {
        self.journal
            .ensure_supervisor_acknowledgement(signing_key, peer_sequence, peer_digest)
    }

    pub fn publish_ready(
        &self,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> Result<AuthenticatedExecutionFrame> {
        let binding = self.journal.binding();
        let boot = self.lease_ready.as_ref().map(|plan| {
            ryeos_state::external_execution::SupervisorReadyBoot {
                boot_id: plan.host.boot_id.clone(),
                verified_input_digests: plan.verified_input_digests.clone(),
                ready_at_ms: lillux::time::timestamp_millis(),
                network_inputs: plan.network_inputs.clone(),
            }
        });
        self.journal.author_supervisor_frame(
            signing_key,
            ExecutionChannelPayload::Ready {
                supervisor_runtime_hash: binding.supervisor_runtime_hash.clone(),
                base_snapshot_hash: binding.base_snapshot_hash.clone(),
                boot,
            },
        )
    }

    /// Author the supervisor's second frame: the host capability probe taken
    /// on the boot Ready named. Nothing is authored, and `None` is returned,
    /// unless this supervisor runs on a leased guest.
    pub fn author_capability_report(
        &self,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> Result<Option<AuthenticatedExecutionFrame>> {
        let Some(plan) = self.lease_ready.as_ref() else {
            return Ok(None);
        };
        let lillux::process_control::HostCapabilities { provided, missing } =
            plan.host.capabilities();
        self.journal
            .author_supervisor_frame(
                signing_key,
                ExecutionChannelPayload::CapabilityReport {
                    boot_id: plan.host.boot_id.clone(),
                    provided,
                    missing,
                },
            )
            .map(Some)
    }

    /// Move one bounded execution observation into the authenticated guest
    /// transcript. The caller must serialize this with controller dispatch and
    /// retry the exact authored frame after transport ambiguity; it must never
    /// read another chunk while this frame remains pending.
    pub fn poll_execution_output(
        &mut self,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> Result<Option<AuthenticatedExecutionFrame>> {
        if self.execution_output_closed {
            return Ok(None);
        }
        if self.pending_execution_output.is_none() {
            match self.launcher.poll_execution_output()? {
                CandidateExecutionOutput::Idle => return Ok(None),
                output => self.pending_execution_output = Some(output),
            }
        }
        let payload = match self
            .pending_execution_output
            .as_ref()
            .context("candidate protocol output disappeared before journal authoring")?
        {
            CandidateExecutionOutput::Bytes(bytes) => {
                ensure!(
                    !bytes.is_empty()
                        && bytes.len() <= ryeos_state::external_execution::MAX_CHUNK_BYTES,
                    "candidate protocol output exceeds its channel bound"
                );
                use base64::Engine as _;
                ExecutionChannelPayload::ProtocolBytes {
                    bytes_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                }
            }
            CandidateExecutionOutput::Closed => ExecutionChannelPayload::ProtocolEof,
            CandidateExecutionOutput::CommandOutput {
                stream,
                offset,
                bytes,
            } => {
                ensure!(
                    !bytes.is_empty()
                        && bytes.len() <= ryeos_state::external_execution::MAX_CHUNK_BYTES,
                    "candidate command output exceeds its channel bound"
                );
                use base64::Engine as _;
                ExecutionChannelPayload::CommandOutput {
                    stream: *stream,
                    offset: *offset,
                    bytes_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                }
            }
            CandidateExecutionOutput::CommandTerminated { observation } => {
                ExecutionChannelPayload::CommandTerminated {
                    observation: observation.clone(),
                }
            }
            CandidateExecutionOutput::Idle => unreachable!("idle output is never retained"),
        };
        let closed = matches!(
            payload,
            ExecutionChannelPayload::ProtocolEof
                | ExecutionChannelPayload::CommandTerminated { .. }
        );
        let authored = self.journal.author_supervisor_frame(signing_key, payload)?;
        self.pending_execution_output = None;
        if closed {
            self.execution_output_closed = true;
        }
        Ok(Some(authored))
    }

    pub fn dispatch_release(&mut self, wire: &[u8]) -> Result<SupervisorApplicationOutcome> {
        ensure!(
            self.pending_protocol.is_none(),
            "release cannot overtake pending protocol input"
        );
        let digest = lillux::sha256_hex(wire);
        match self.journal.record_and_claim(wire)? {
            GuestApplicationClaim::New(token) => {
                let (_, performed) = self
                    .journal
                    .apply_once(token, |frame| self.launcher.release(frame))?;
                let ack = self.journal.finish(performed)?;
                self.launcher.acknowledge_finish(ack.frame_digest())?;
                Ok(SupervisorApplicationOutcome::Applied)
            }
            GuestApplicationClaim::AlreadyApplied => {
                self.launcher.acknowledge_finish(&digest)?;
                Ok(SupervisorApplicationOutcome::FinishReconciled)
            }
            GuestApplicationClaim::AlreadyClaimed => {
                Ok(SupervisorApplicationOutcome::ClaimedUnknown)
            }
            GuestApplicationClaim::Revoked => Ok(SupervisorApplicationOutcome::Revoked),
        }
    }

    /// Close the candidate's protocol input exactly once. A partially applied
    /// protocol frame keeps its claim and refuses the close until it finishes,
    /// so the close always lands after every applied byte.
    pub fn dispatch_protocol_input_closed(
        &mut self,
        wire: &[u8],
    ) -> Result<SupervisorApplicationOutcome> {
        ensure!(
            self.pending_protocol.is_none(),
            "protocol input closure cannot overtake pending protocol input"
        );
        let digest = lillux::sha256_hex(wire);
        match self.journal.record_and_claim(wire)? {
            GuestApplicationClaim::New(token) => {
                let (_, performed) = self
                    .journal
                    .apply_once(token, |frame| self.launcher.close_protocol_input(frame))?;
                let ack = self.journal.finish(performed)?;
                self.launcher.acknowledge_finish(ack.frame_digest())?;
                Ok(SupervisorApplicationOutcome::Applied)
            }
            GuestApplicationClaim::AlreadyApplied => {
                self.launcher.acknowledge_finish(&digest)?;
                Ok(SupervisorApplicationOutcome::FinishReconciled)
            }
            GuestApplicationClaim::AlreadyClaimed => {
                Ok(SupervisorApplicationOutcome::ClaimedUnknown)
            }
            GuestApplicationClaim::Revoked => Ok(SupervisorApplicationOutcome::Revoked),
        }
    }

    /// Apply at most one native pipe write. The same opaque claim token is
    /// retained between partial writes; a different wire cannot replace it.
    pub fn dispatch_protocol_chunk(&mut self, wire: &[u8]) -> Result<SupervisorApplicationOutcome> {
        let digest = lillux::sha256_hex(wire);
        let token = match self.pending_protocol.take() {
            Some(token) => {
                ensure!(
                    token.frame_digest() == digest,
                    "protocol continuation changed its claimed frame"
                );
                token
            }
            None => match self.journal.record_and_claim(wire)? {
                GuestApplicationClaim::New(token) => token,
                GuestApplicationClaim::AlreadyApplied => {
                    self.launcher.acknowledge_finish(&digest)?;
                    return Ok(SupervisorApplicationOutcome::FinishReconciled);
                }
                GuestApplicationClaim::AlreadyClaimed => {
                    return Ok(SupervisorApplicationOutcome::ClaimedUnknown);
                }
                GuestApplicationClaim::Revoked => {
                    return Ok(SupervisorApplicationOutcome::Revoked);
                }
            },
        };
        match self
            .journal
            .apply_protocol_chunk(token, |frame, _| self.launcher.apply_protocol_chunk(frame))?
        {
            GuestProtocolApplication::Pending(token) => {
                self.pending_protocol = Some(token);
                Ok(SupervisorApplicationOutcome::Partial)
            }
            GuestProtocolApplication::Performed(performed) => {
                let ack = self.journal.finish(performed)?;
                self.launcher.acknowledge_finish(ack.frame_digest())?;
                Ok(SupervisorApplicationOutcome::Applied)
            }
        }
    }

    pub fn dispatch_cancel(&mut self, wire: &[u8]) -> Result<SupervisorApplicationOutcome> {
        // Cancellation terminally overtakes a process-local partial token. Its
        // durable input claim stays unknown and can never be reconstructed.
        self.pending_protocol = None;
        let committed = self.journal.commit_terminal_revocation(wire)?;
        let appended = self.journal.try_append_terminal_observation(&committed);
        let observation_blocked = matches!(appended, RevocationAppendOutcome::Blocked { .. });
        match self.journal.claim_terminal_revocation(&committed)? {
            GuestTerminalApplicationClaim::New(token) => {
                let (_, performed) = self
                    .journal
                    .apply_terminal_revocation(token, |frame| self.launcher.cancel(frame))?;
                let ack = self.journal.finish_terminal_revocation(performed)?;
                self.launcher.acknowledge_finish(ack.frame_digest())?;
                Ok(if observation_blocked {
                    SupervisorApplicationOutcome::RevokedAwaitingCleanup
                } else {
                    SupervisorApplicationOutcome::Applied
                })
            }
            GuestTerminalApplicationClaim::AlreadyApplied => {
                self.launcher.acknowledge_finish(committed.frame_digest())?;
                Ok(if observation_blocked {
                    SupervisorApplicationOutcome::RevokedAwaitingCleanup
                } else {
                    SupervisorApplicationOutcome::FinishReconciled
                })
            }
            GuestTerminalApplicationClaim::AlreadyClaimed => {
                Ok(SupervisorApplicationOutcome::RevokedAwaitingCleanup)
            }
        }
    }

    pub fn dispatch_quiesce(
        &mut self,
        wire: &[u8],
        authority: &PinnedStateAuthority,
        signing_key: &lillux::crypto::Ed25519SigningKey,
        occurrence_digest: &str,
        bootstrap_digest: &str,
    ) -> Result<SupervisorCaptureOutcome> {
        ensure!(
            self.journal.binding().execution_mode == ExternalExecutionMode::StructuredSession {},
            "qualification session cannot capture or export a candidate"
        );
        ensure!(
            self.pending_protocol.is_none(),
            "quiescence cannot overtake pending protocol input"
        );
        let quiesce = ryeos_state::external_execution::SignedExecutionFrame::decode_and_verify_in_guest_window(
            wire,
            self.journal.binding(),
            self.journal.window(),
        )?;
        let capture = match self.journal.record_and_claim(wire)? {
            GuestApplicationClaim::New(token) => {
                let (capture, performed) = self
                    .journal
                    .apply_once(token, |frame| self.launcher.capture(frame))?;
                ensure!(
                    capture.occurrence_digest == occurrence_digest,
                    "launcher capture changed its exact occurrence"
                );
                self.journal
                    .record_native_capture(authority, &quiesce, &capture)?;
                let acknowledged = self.journal.finish(performed)?;
                self.launcher
                    .acknowledge_finish(acknowledged.frame_digest())?;
                capture
            }
            GuestApplicationClaim::AlreadyClaimed | GuestApplicationClaim::AlreadyApplied => {
                let capture = self
                    .journal
                    .native_capture_for_quiesce(quiesce.digest())?
                    .context(
                        "quiescence is claimed/applied without durable native capture evidence",
                    )?;
                ensure!(
                    capture.occurrence_digest == occurrence_digest,
                    "durable capture changed its exact occurrence"
                );
                self.journal
                    .record_native_capture(authority, &quiesce, &capture)?;
                let acknowledged = self
                    .journal
                    .reconcile_native_capture_application(&capture)?;
                self.launcher
                    .acknowledge_finish(acknowledged.frame_digest())?;
                capture
            }
            GuestApplicationClaim::Revoked => {
                anyhow::bail!("external quiescence was durably revoked")
            }
        };
        let guard = authority.acquire_shared_guard()?;
        let source = CandidateExportSource::new(
            authority,
            &guard,
            self.journal.binding().clone(),
            &capture.snapshot_hash,
            capture.output_capture_hash.as_deref(),
            &capture.completion_request_digest,
            &capture.writer_exclusion_evidence_hash,
        )?;
        let sealed = match self.journal.supervisor_export_for_capture(&capture)? {
            Some(sealed) => sealed,
            None => {
                let mut payloads = Vec::new();
                source.emit_chunks(|payload| {
                    payloads.push(payload);
                    Ok(())
                })?;
                payloads.push(ExecutionChannelPayload::ExportSealed {
                    candidate_snapshot_hash: capture.snapshot_hash.clone(),
                    candidate_output_capture_hash: capture.output_capture_hash.clone(),
                    completion_request_digest: capture.completion_request_digest.clone(),
                    writer_exclusion_evidence_hash: capture.writer_exclusion_evidence_hash.clone(),
                });
                self.journal
                    .author_supervisor_frames(signing_key, payloads)?
                    .pop()
                    .context("external export batch lost its sealed terminator")?
            }
        };
        let retained = source.validate_retention()?;
        let publication_key = DurableCasPublicationKey::external_candidate_occurrence(
            &self.journal.binding().digest()?,
            occurrence_digest,
        )?;
        let mut stage = authority
            .require_recovery()?
            .open_durable_cas_upload_admitted(
                &guard,
                &capture.durable_stage_id,
                bootstrap_digest,
            )?;
        stage.ensure_publication_contract(&publication_key, None)?;
        let receipt = self.journal.retain_export(
            authority,
            &retained,
            &sealed,
            occurrence_digest,
            &mut stage,
        )?;
        // Native retention proves that these exact candidate bytes remain
        // available to transfer. It does not apply the supervisor-authored
        // ExportSealed observation at the controller. Leave the outbound frame
        // pending until signed controller acknowledgement reports its actual
        // destination-side application state.
        Ok(SupervisorCaptureOutcome {
            receipt,
            sealed_frame: sealed.canonical().to_owned(),
        })
    }

    /// Q-only normal native settlement. The initiating command carries no
    /// semantic success claim; the guest signs only its already durable native
    /// row after the one-shot command has an applied journal state.
    pub fn dispatch_qualification_complete(
        &mut self,
        wire: &[u8],
        signing_key: &lillux::crypto::Ed25519SigningKey,
        occurrence_digest: &str,
        authority: &PinnedStateAuthority,
        program: &ryeos_state::external_execution::admission::AdmittedExternalExecutionProgram,
    ) -> Result<SupervisorApplicationOutcome> {
        let ryeos_state::external_execution::admission::AdmittedExternalExecutionProgram::QualificationStructuredSession(program) = program else {
            anyhow::bail!("qualification completion has no originally admitted Q program");
        };
        ensure!(
            matches!(
                self.journal.binding().execution_mode,
                ExternalExecutionMode::QualificationStructuredSession {}
            ) && self.pending_protocol.is_none()
                && program.digest()? == self.journal.binding().candidate_program_digest,
            "qualification completion cannot overtake a live protocol application"
        );
        let completion = ryeos_state::external_execution::SignedExecutionFrame::decode_and_verify_in_guest_window(
            wire,
            self.journal.binding(),
            self.journal.window(),
        )?;
        let fresh = match self.journal.record_and_claim(wire)? {
            GuestApplicationClaim::New(token) => {
                let (settled, performed) = self
                    .journal
                    .apply_once(token, |frame| self.launcher.complete_qualification(frame))?;
                self.journal.record_qualification_scope_settlement(
                    authority,
                    program,
                    &completion,
                    occurrence_digest,
                    settled.exit,
                    settled.fixture_capture.as_ref().map(|capture| {
                        (
                            capture.bytes.as_slice(),
                            capture.blob_hash.as_str(),
                            capture.normalized_mode,
                        )
                    }),
                )?;
                let acknowledged = self.journal.finish(performed)?;
                self.launcher
                    .acknowledge_finish(acknowledged.frame_digest())?;
                true
            }
            GuestApplicationClaim::AlreadyClaimed | GuestApplicationClaim::AlreadyApplied => {
                let retained = self
                    .journal
                    .qualification_scope_settlement_for_completion(authority, program, &completion)?
                    .context(
                        "qualification completion is uncertain without a native settlement row",
                    )?;
                ensure!(
                    retained.observation.launcher_occurrence_digest == occurrence_digest,
                    "qualification completion changed its retained launcher occurrence"
                );
                let acknowledged = self
                    .journal
                    .reconcile_qualification_scope_settlement_application(
                        authority,
                        program,
                        &completion,
                    )?;
                self.launcher
                    .acknowledge_finish(acknowledged.frame_digest())?;
                false
            }
            GuestApplicationClaim::Revoked => {
                anyhow::bail!("qualification completion was durably revoked")
            }
        };
        self.journal.ensure_qualification_scope_settled_frame(
            authority,
            program,
            signing_key,
            &completion,
        )?;
        Ok(if fresh {
            SupervisorApplicationOutcome::Applied
        } else {
            SupervisorApplicationOutcome::FinishReconciled
        })
    }

    pub fn into_parts(self) -> (LiveGuestJournal, L) {
        (self.journal, self.launcher)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ryeos_state::external_execution::guest_journal::{
        AuthenticatedLauncherReady, LauncherOccurrenceEvidence, PreparedGuestJournal,
    };
    use ryeos_state::external_execution::{
        ExecutionChannelBinding, ExecutionFrame, NativeNamespaceExit,
        NativeWriterExclusionMechanism, NativeWriterExclusionObservation, SignedExecutionFrame,
    };
    use ryeos_state::objects::{ProjectFile, ProjectSnapshot, ProjectSnapshotPolicy, ProjectTree};

    use super::*;

    #[derive(Default)]
    struct RecordingLauncher {
        capture: Option<DurableNativeCandidateCapture>,
        releases: usize,
        captures: usize,
        finish_acks: Vec<String>,
        protocol_output: std::collections::VecDeque<CandidateExecutionOutput>,
        protocol_output_polls: usize,
    }

    impl ExternalCandidateLauncherClient for RecordingLauncher {
        fn release(&mut self, _frame: &AuthenticatedExecutionFrame) -> Result<()> {
            self.releases += 1;
            Ok(())
        }

        fn poll_applied_launch(
            &mut self,
        ) -> Result<Option<lillux::LinuxSandboxAppliedLaunchReceipt>> {
            Ok(None)
        }

        fn apply_protocol_chunk(&mut self, _frame: &AuthenticatedExecutionFrame) -> Result<usize> {
            anyhow::bail!("test launcher does not admit protocol input")
        }

        fn close_protocol_input(&mut self, _frame: &AuthenticatedExecutionFrame) -> Result<()> {
            anyhow::bail!("test launcher does not admit protocol input closure")
        }

        fn cancel(&mut self, _frame: &AuthenticatedExecutionFrame) -> Result<()> {
            anyhow::bail!("test launcher does not admit cancellation")
        }

        fn complete_qualification(
            &mut self,
            _frame: &AuthenticatedExecutionFrame,
        ) -> Result<crate::backends::linux::NativeQualificationCompletion> {
            anyhow::bail!("test launcher does not admit qualification completion")
        }

        fn capture(
            &mut self,
            _frame: &AuthenticatedExecutionFrame,
        ) -> Result<DurableNativeCandidateCapture> {
            self.captures += 1;
            self.capture.clone().context("test capture is absent")
        }

        fn acknowledge_finish(&mut self, frame_digest: &str) -> Result<()> {
            self.finish_acks.push(frame_digest.to_owned());
            Ok(())
        }

        fn poll_execution_output(&mut self) -> Result<CandidateExecutionOutput> {
            self.protocol_output_polls += 1;
            Ok(self
                .protocol_output
                .pop_front()
                .unwrap_or(CandidateExecutionOutput::Idle))
        }
    }

    fn signed_owner_frame(
        binding: &ExecutionChannelBinding,
        owner: &lillux::crypto::Ed25519SigningKey,
        sequence: u64,
        previous_frame_digest: Option<String>,
        payload: ExecutionChannelPayload,
    ) -> AuthenticatedExecutionFrame {
        let signed = SignedExecutionFrame::sign(
            ExecutionFrame {
                schema: 1,
                binding_digest: binding.digest().unwrap(),
                direction: ChannelDirection::OwnerToSupervisor,
                sequence,
                previous_frame_digest,
                acknowledged_peer_sequence: 1,
                payload,
            },
            binding,
            owner,
        )
        .unwrap();
        let wire = lillux::canonical_json(&serde_json::to_value(signed).unwrap()).unwrap();
        SignedExecutionFrame::decode_and_verify(
            wire.as_bytes(),
            binding,
            lillux::time::timestamp_millis(),
        )
        .unwrap()
    }

    #[test]
    fn complete_capture_replay_reuses_exact_receipt_without_second_native_capture() {
        let state_root = tempfile::tempdir().unwrap();
        let state = ryeos_state::test_support::TestState::open(
            state_root.path(),
            Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let authority = state.pinned_authority().unwrap();
        let cas = authority.cas_store().unwrap();
        let policy = ProjectSnapshotPolicy::new(
            ryeos_state::project_sync::ProjectSyncScope::FullProject,
            vec![],
            vec![],
            Default::default(),
        )
        .unwrap();
        let policy_hash = cas.store_object(&policy.to_value()).unwrap();
        let candidate_bytes = b"print('retained external candidate')\n";
        let candidate_blob_hash = cas.store_blob(candidate_bytes).unwrap();
        let file = ProjectFile {
            blob_hash: candidate_blob_hash.clone(),
            size: candidate_bytes.len() as u64,
            normalized_mode: ProjectFile::REGULAR_MODE,
        };
        let file_hash = cas.store_object(&file.to_value()).unwrap();
        let tree = ProjectTree {
            files: [("main.py".to_owned(), file_hash.clone())]
                .into_iter()
                .collect(),
        };
        let tree_hash = cas.store_object(&tree.to_value()).unwrap();
        let base = ProjectSnapshot {
            project_tree_hash: tree_hash.clone(),
            effective_policy_hash: policy_hash.clone(),
            parent_hashes: vec![],
            created_at: "2026-09-20T00:00:00Z".into(),
            message: None,
            source: "external-supervisor-replay-base".into(),
            restored_from: None,
        };
        let base_hash = cas.store_object(&base.to_value()).unwrap();
        let candidate = ProjectSnapshot {
            project_tree_hash: tree_hash.clone(),
            effective_policy_hash: policy_hash.clone(),
            parent_hashes: vec![base_hash.clone()],
            created_at: "2026-09-20T00:00:01Z".into(),
            message: None,
            source: "external_candidate_terminal_capture".into(),
            restored_from: None,
        };
        let snapshot_hash = cas.store_object(&candidate.to_value()).unwrap();

        let owner = lillux::crypto::generate_signing_key();
        let supervisor_key = lillux::crypto::generate_signing_key();
        let now = lillux::time::timestamp_millis();
        let binding = ExecutionChannelBinding {
            schema: ryeos_state::external_execution::EXECUTION_CHANNEL_BINDING_SCHEMA,
            execution_mode:
                ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {},
            placement_thread_id: "T-external-supervisor-replay".into(),
            allocation_request_digest: "a".repeat(64),
            occurrence_id: "occurrence-external-supervisor-replay".into(),
            admitted_capsule_hash: "b".repeat(64),
            base_snapshot_hash: base_hash,
            execution_binding_hash: "c".repeat(64),
            supervisor_runtime_hash: "d".repeat(64),
            candidate_program_digest: "0".repeat(64),
            channel_nonce: "e".repeat(64),
            owner_public_key: STANDARD.encode(owner.public_key().raw_bytes()),
            supervisor_public_key: STANDARD.encode(supervisor_key.public_key().raw_bytes()),
            issued_at_ms: now - 1_000,
            execution_deadline_ms: now + 60_000,
            expires_at_ms: now + 120_000,
            candidate_export_max_bytes: 1024 * 1024,
            max_frames: 32,
            max_bytes: 2 * 1024 * 1024,
        };
        let journal_root = tempfile::tempdir().unwrap();
        let journal_directory = lillux::PinnedDirectory::open(journal_root.path())
            .unwrap()
            .unwrap();
        journal_directory.tighten_owner_private_directory().unwrap();
        let bootstrap_digest = "f".repeat(64);
        let prepared = PreparedGuestJournal::create(
            journal_directory,
            &authority,
            &bootstrap_digest,
            binding.clone(),
            ryeos_state::external_execution::guest_window::GuestChannelWindow::starting_now_for_single_clock_harness(&binding).unwrap(),
            state.host().factory(),
            state.host().destination(),
            &ryeos_state::external_execution::native_journal::testing::census(state.host()))
        .unwrap();
        let occurrence = LauncherOccurrenceEvidence::from_held_launcher(
            lillux::ExactProcessIdentity {
                boot_id: "external-supervisor-replay-boot".into(),
                target_pid: 200,
                target_start_time_ticks: 300,
                group_leader_pid: 200,
                group_leader_start_time_ticks: 300,
                pid_namespace: lillux::current_pid_namespace().unwrap(),
                group_basis: lillux::GroupBasis::ProcessGroup,
            },
            &"1".repeat(64),
            &"2".repeat(64),
        )
        .unwrap();
        let occurrence_digest = occurrence.digest().unwrap();
        let live = prepared
            .bind_launcher(occurrence)
            .unwrap()
            .mark_launcher_ready(
                AuthenticatedLauncherReady::from_handshake_transcript(&"3".repeat(64)).unwrap(),
            )
            .unwrap();

        let completion_request_digest = "4".repeat(64);
        let observation = NativeWriterExclusionObservation {
            schema: 1,
            binding_digest: binding.digest().unwrap(),
            base_snapshot_hash: binding.base_snapshot_hash.clone(),
            completion_request_digest: completion_request_digest.clone(),
            mechanism: NativeWriterExclusionMechanism::NamespaceInitReaped,
            exit: NativeNamespaceExit::Code(0),
        };
        let writer_exclusion_evidence_hash = cas
            .store_blob(
                lillux::canonical_json(&serde_json::to_value(observation).unwrap())
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let publication_key = DurableCasPublicationKey::external_candidate_occurrence(
            &binding.digest().unwrap(),
            &occurrence_digest,
        )
        .unwrap();
        let mut stage = authority
            .require_recovery()
            .unwrap()
            .begin_durable_cas_upload_admitted(
                &guard,
                &bootstrap_digest,
                "external-supervisor-replay-capture",
                &publication_key,
                None,
            )
            .unwrap();
        let objects = BTreeSet::from([snapshot_hash.clone(), tree_hash, policy_hash, file_hash]);
        let blobs = BTreeSet::from([candidate_blob_hash, writer_exclusion_evidence_hash.clone()]);
        stage
            .protect_cas_closure(
                &guard,
                objects.iter().map(String::as_str),
                blobs.iter().map(String::as_str),
            )
            .unwrap();
        let capture = DurableNativeCandidateCapture {
            quiesce_frame_digest: String::new(),
            occurrence_digest: occurrence_digest.clone(),
            durable_stage_id: stage.staging_id().to_owned(),
            snapshot_hash,
            output_capture_hash: None,
            completion_request_digest: completion_request_digest.clone(),
            writer_exclusion_evidence_hash,
        };
        drop(stage);
        drop(guard);

        let launcher = RecordingLauncher {
            capture: Some(capture),
            ..Default::default()
        };
        let mut runtime = SerializedExternalCandidateSupervisor::new(live, launcher);
        let ready = runtime.publish_ready(&supervisor_key).unwrap();
        let ready_ack = signed_owner_frame(
            &binding,
            &owner,
            1,
            None,
            ExecutionChannelPayload::Acknowledge {
                peer_frame_sequence: ready.frame().sequence,
                peer_frame_digest: ready.digest().to_owned(),
                application: ryeos_state::external_execution::ExecutionFrameApplication::Applied,
            },
        );
        runtime
            .record_owner_acknowledgement(ready_ack.canonical().as_bytes())
            .unwrap();
        runtime
            .launcher
            .protocol_output
            .push_back(CandidateExecutionOutput::Bytes(
                b"retained-before-journal".to_vec(),
            ));
        assert!(runtime.poll_execution_output(&supervisor_key).is_err());
        assert_eq!(runtime.launcher.protocol_output_polls, 1);
        let release = signed_owner_frame(
            &binding,
            &owner,
            2,
            Some(ready_ack.digest().to_owned()),
            ExecutionChannelPayload::Release,
        );
        assert_eq!(
            runtime
                .dispatch_release(release.canonical().as_bytes())
                .unwrap(),
            SupervisorApplicationOutcome::Applied
        );
        let protocol = runtime
            .poll_execution_output(&supervisor_key)
            .unwrap()
            .unwrap();
        assert_eq!(
            protocol.protocol_bytes().unwrap(),
            b"retained-before-journal".to_vec()
        );
        assert_eq!(runtime.launcher.protocol_output_polls, 1);
        runtime
            .launcher
            .protocol_output
            .push_back(CandidateExecutionOutput::Closed);
        runtime
            .launcher
            .protocol_output
            .push_back(CandidateExecutionOutput::Closed);
        let eof = runtime
            .poll_execution_output(&supervisor_key)
            .unwrap()
            .unwrap();
        assert!(matches!(
            eof.frame().payload,
            ExecutionChannelPayload::ProtocolEof
        ));
        assert!(
            runtime
                .poll_execution_output(&supervisor_key)
                .unwrap()
                .is_none()
        );
        assert_eq!(runtime.launcher.protocol_output_polls, 2);
        assert_eq!(runtime.launcher.protocol_output.len(), 1);
        let quiesce = signed_owner_frame(
            &binding,
            &owner,
            3,
            Some(release.digest().to_owned()),
            ExecutionChannelPayload::Quiesce {
                completion_request_digest,
            },
        );
        runtime
            .launcher
            .capture
            .as_mut()
            .unwrap()
            .quiesce_frame_digest = quiesce.digest().to_owned();
        let first = runtime
            .dispatch_quiesce(
                quiesce.canonical().as_bytes(),
                &authority,
                &supervisor_key,
                &occurrence_digest,
                &bootstrap_digest,
            )
            .unwrap();
        let repeated = runtime
            .dispatch_quiesce(
                quiesce.canonical().as_bytes(),
                &authority,
                &supervisor_key,
                &occurrence_digest,
                &bootstrap_digest,
            )
            .unwrap();
        assert_eq!(first.receipt.staging_id(), repeated.receipt.staging_id());
        assert_eq!(first.sealed_frame, repeated.sealed_frame);
        let sealed = SignedExecutionFrame::decode_and_verify(
            first.sealed_frame.as_bytes(),
            &binding,
            binding.issued_at_ms,
        )
        .unwrap();
        let retained_ack = signed_owner_frame(
            &binding,
            &owner,
            4,
            Some(quiesce.digest().to_owned()),
            ExecutionChannelPayload::Acknowledge {
                peer_frame_sequence: sealed.frame().sequence,
                peer_frame_digest: sealed.digest().to_owned(),
                application: ryeos_state::external_execution::ExecutionFrameApplication::Retained,
            },
        );
        assert!(
            runtime
                .record_owner_acknowledgement(retained_ack.canonical().as_bytes())
                .unwrap()
        );
        let (journal, launcher) = runtime.into_parts();
        assert_eq!(launcher.releases, 1);
        assert_eq!(launcher.captures, 1);
        assert_eq!(launcher.finish_acks.len(), 3);
        journal.validate().unwrap();
        ryeos_state::external_execution::native_journal::testing::retire(
            state.host(),
            journal.close(),
        );
    }
    fn lease_fixture_binding(
        owner: &lillux::crypto::Ed25519SigningKey,
        supervisor_key: &lillux::crypto::Ed25519SigningKey,
    ) -> ExecutionChannelBinding {
        let now = lillux::time::timestamp_millis();
        ExecutionChannelBinding {
            schema: ryeos_state::external_execution::EXECUTION_CHANNEL_BINDING_SCHEMA,
            execution_mode:
                ryeos_external_execution_contract::ExternalExecutionMode::StructuredSession {},
            placement_thread_id: "T-external-supervisor-lease".into(),
            allocation_request_digest: "a".repeat(64),
            occurrence_id: "occurrence-external-supervisor-lease".into(),
            admitted_capsule_hash: "b".repeat(64),
            base_snapshot_hash: "9".repeat(64),
            execution_binding_hash: "c".repeat(64),
            supervisor_runtime_hash: "d".repeat(64),
            candidate_program_digest: "0".repeat(64),
            channel_nonce: "e".repeat(64),
            owner_public_key: STANDARD.encode(owner.public_key().raw_bytes()),
            supervisor_public_key: STANDARD.encode(supervisor_key.public_key().raw_bytes()),
            issued_at_ms: now - 1_000,
            execution_deadline_ms: now + 60_000,
            expires_at_ms: now + 120_000,
            candidate_export_max_bytes: 1024 * 1024,
            max_frames: 32,
            max_bytes: 2 * 1024 * 1024,
        }
    }

    fn lease_fixture_live_journal(
        state: &ryeos_state::test_support::TestState,
        binding: &ExecutionChannelBinding,
        journal_root: &std::path::Path,
    ) -> LiveGuestJournal {
        let authority = state.pinned_authority().unwrap();
        let journal_directory = lillux::PinnedDirectory::open(journal_root)
            .unwrap()
            .unwrap();
        journal_directory.tighten_owner_private_directory().unwrap();
        let prepared = PreparedGuestJournal::create(
            journal_directory,
            &authority,
            &"f".repeat(64),
            binding.clone(),
            ryeos_state::external_execution::guest_window::GuestChannelWindow::starting_now_for_single_clock_harness(binding).unwrap(),
            state.host().factory(),
            state.host().destination(),
            &ryeos_state::external_execution::native_journal::testing::census(state.host()))
        .unwrap();
        let occurrence = LauncherOccurrenceEvidence::from_held_launcher(
            lillux::ExactProcessIdentity {
                boot_id: "external-supervisor-lease-boot".into(),
                target_pid: 200,
                target_start_time_ticks: 300,
                group_leader_pid: 200,
                group_leader_start_time_ticks: 300,
                pid_namespace: lillux::current_pid_namespace().unwrap(),
                group_basis: lillux::GroupBasis::ProcessGroup,
            },
            &"1".repeat(64),
            &"2".repeat(64),
        )
        .unwrap();
        prepared
            .bind_launcher(occurrence)
            .unwrap()
            .mark_launcher_ready(
                AuthenticatedLauncherReady::from_handshake_transcript(&"3".repeat(64)).unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn lease_mode_binds_the_boot_and_authors_the_report_second_and_release_launches() {
        let state_root = tempfile::tempdir().unwrap();
        let state = ryeos_state::test_support::TestState::open(
            state_root.path(),
            Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let owner = lillux::crypto::generate_signing_key();
        let supervisor_key = lillux::crypto::generate_signing_key();
        let binding = lease_fixture_binding(&owner, &supervisor_key);
        let journal_root = tempfile::tempdir().unwrap();
        let live = lease_fixture_live_journal(&state, &binding, journal_root.path());
        let inputs = vec!["5".repeat(64), "6".repeat(64), "7".repeat(64)];
        let plan = LeaseReadyPlan::observe(inputs.clone(), Vec::new()).unwrap();
        let mut runtime =
            SerializedExternalCandidateSupervisor::new(live, RecordingLauncher::default())
                .with_lease_ready(plan);
        assert!(runtime.is_lease_ready());

        let ready = runtime.publish_ready(&supervisor_key).unwrap();
        let ExecutionChannelPayload::Ready {
            boot: Some(boot), ..
        } = &ready.frame().payload
        else {
            panic!("a leased guest Ready names its boot");
        };
        assert_eq!(boot.verified_input_digests, inputs);
        assert!(!boot.boot_id.is_empty());

        let report = runtime
            .author_capability_report(&supervisor_key)
            .unwrap()
            .expect("a leased guest reports its capabilities");
        assert_eq!(report.frame().sequence, 2);
        assert_eq!(
            report.frame().previous_frame_digest.as_deref(),
            Some(ready.digest())
        );
        let ExecutionChannelPayload::CapabilityReport {
            boot_id, provided, ..
        } = &report.frame().payload
        else {
            panic!("the second frame is the capability report");
        };
        assert_eq!(boot_id, &boot.boot_id);
        assert!(provided.contains_key("time"));

        // Neither frame starts the candidate; only the owner's Release does.
        assert_eq!(runtime.launcher.releases, 0);
        let release =
            signed_owner_frame(&binding, &owner, 1, None, ExecutionChannelPayload::Release);
        assert_eq!(
            runtime
                .dispatch_release(release.canonical().as_bytes())
                .unwrap(),
            SupervisorApplicationOutcome::Applied
        );
        assert_eq!(runtime.launcher.releases, 1);

        let (journal, _launcher) = runtime.into_parts();
        ryeos_state::external_execution::native_journal::testing::retire(
            state.host(),
            journal.close(),
        );
    }

    #[test]
    fn ordinary_mode_ready_names_no_boot_and_no_report_follows() {
        let state_root = tempfile::tempdir().unwrap();
        let state = ryeos_state::test_support::TestState::open(
            state_root.path(),
            Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let owner = lillux::crypto::generate_signing_key();
        let supervisor_key = lillux::crypto::generate_signing_key();
        let binding = lease_fixture_binding(&owner, &supervisor_key);
        let journal_root = tempfile::tempdir().unwrap();
        let live = lease_fixture_live_journal(&state, &binding, journal_root.path());
        let runtime =
            SerializedExternalCandidateSupervisor::new(live, RecordingLauncher::default());
        assert!(!runtime.is_lease_ready());

        let ready = runtime.publish_ready(&supervisor_key).unwrap();
        assert!(matches!(
            ready.frame().payload,
            ExecutionChannelPayload::Ready { boot: None, .. }
        ));
        assert!(
            runtime
                .author_capability_report(&supervisor_key)
                .unwrap()
                .is_none()
        );
        assert_eq!(runtime.launcher.releases, 0);

        let (journal, _launcher) = runtime.into_parts();
        ryeos_state::external_execution::native_journal::testing::retire(
            state.host(),
            journal.close(),
        );
    }
}
