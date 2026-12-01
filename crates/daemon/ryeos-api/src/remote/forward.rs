//! Shared remote execution forward.
//!
//! `execute_unary_forward` implements the push → execute → pull/apply cycle.
//! Used by:
//! - `remote_execute` handler (existing explicit remote execution)
//! - `execute_mode` response mode (target-site forwarding)
//!
//! `execute_streaming_forward` shares its push and its pull/apply and differs
//! only in the execute step: an accepted-mode launch whose live stream the
//! caller opens through the relay (`remote::stream_relay`).
//!
//! The helper takes an already-resolved `ResolvedRemote` (from Phase 1's
//! `resolve_remote_by_site_id`) so it doesn't duplicate remote config
//! lookup logic. Callers are responsible for:
//! - resolving the remote
//! - validating project bindings
//! - resolving ignore rules
//! - checking self-target conditions
//!
//! The impl doc calls this "one production implementation of
//! push/execute/pull".

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use ryeos_state::project_identity::PushedProject;

use crate::remote::client::RemoteClient;
use crate::remote::config::ResolvedRemote;
use crate::remote::pull::{PullResultsError, extract_snapshot_hash, pull_results};
use crate::remote::push::{PushResult, push_project, push_snapshot_generation};
use crate::remote::result_attestation::ResultAttestationError;
use ryeos_app::execution_policy::{
    ExecutionPolicy, ExecutionTarget, PinnedRealization, PinnedSource, ProjectExecutionPolicy,
    TerminalPublication,
};
use ryeos_app::ignore::IgnoreMatcher;
use ryeos_app::state::AppState;
use ryeos_state::{
    FinishSyncJobAttempt, NewSyncJob, NewSyncJobAttempt, PinnedStateAuthority, SyncJobAttemptState,
    SyncJobState, SyncJobUpdate,
};

/// Request shape for the shared unary forward helper.
///
/// Designed so both the explicit `remote_execute` handler and the
/// future `execute_mode` target-site forwarding path can construct
/// this from their respective request types.
pub struct RemoteForwardRequest<'a> {
    /// Already-resolved remote (from `resolve_remote_by_site_id`
    /// or `from_named_remote`).
    pub remote: &'a ResolvedRemote,
    /// Canonical item ref to execute on the remote.
    pub item_ref: &'a str,
    /// Complete canonical secondary execution identity.
    pub ref_bindings: &'a BTreeMap<String, String>,
    /// Local project root path. `None` for --no-project mode.
    pub local_project_path: Option<&'a Path>,
    /// Exact already-admitted local generation to upload. When absent, the
    /// explicit remote-execute workflow captures `local_project_path` now.
    pub source_snapshot_hash: Option<&'a str>,
    /// Remote project path used in the /execute body.
    pub remote_project_path: &'a str,
    /// The bound project name the pushed head is keyed by. `None` only for
    /// --no-project mode, which pushes the caller's no-project head.
    pub project_name: Option<&'a ryeos_state::project_identity::ProjectName>,
    /// The project owner the binding recorded at bind. Sent as
    /// `expected_owner` on every head push and on the execute call; the
    /// remote compares it with its own resolver and refuses
    /// `remote_owner_changed`. Never used as the owner. `None` only without a
    /// binding (--no-project mode).
    pub remote_owner: Option<&'a ryeos_state::principal_id::PrincipalId>,
    /// Parameters for the item.
    pub parameters: Value,
    /// Exact execution contract to present to the destination node. Routing
    /// fields have already been projected into destination-local terms.
    pub execution_policy: &'a ExecutionPolicy,
    /// Acting principal (caller identity).
    pub acting_principal: &'a str,
    /// Ignore rules for project ingest.
    pub remote_ignore: &'a IgnoreMatcher,
    /// Optional method call. Forwarded as-is to the remote /execute body's
    /// `call` block. `None` → the remote uses its default method.
    pub call: Option<&'a ryeos_engine::method_call::MethodCall>,
}

/// Result from the shared unary forward helper.
pub struct RemoteForwardResult {
    /// Durable source-local job coordinate for this exact forward operation.
    pub job_id: String,
    /// The full remote execute response JSON.
    pub remote_result: Value,
    /// Push summary.
    pub push_summary: PushSummary,
    /// Snapshot hash of the remote execution result.
    pub result_snapshot_hash: Option<String>,
    /// Pull summary.
    pub pull_summary: Option<PullSummary>,
}

/// Push-phase summary for the response envelope.
pub struct PushSummary {
    pub pushed_snapshot_hash: String,
    pub tree_entries: usize,
    pub blobs_uploaded: usize,
    pub blobs_skipped: usize,
}

/// Pull-phase summary for the response envelope.
pub struct PullSummary {
    pub snapshot_hash: String,
    pub cas_objects_fetched: usize,
    pub files_updated: usize,
    pub files_deleted: usize,
}

fn requests_terminal_project_generation(policy: &ExecutionPolicy) -> bool {
    matches!(
        &policy.project,
        ryeos_app::execution_policy::ProjectExecutionPolicy::Pinned {
            realization: ryeos_app::execution_policy::PinnedRealization::Cow {
                terminal_publication: ryeos_app::execution_policy::TerminalPublication::RetainResult
                    | ryeos_app::execution_policy::TerminalPublication::RetainCurrentHead
                    | ryeos_app::execution_policy::TerminalPublication::AdvanceHead { .. },
            },
            ..
        }
    )
}

/// Require the successful terminal evidence promised by a wait-mode remote
/// execution before interpreting any project-publication fields.
///
/// `/execute` deliberately returns an authenticated result envelope even when
/// the workload fails. That is a settled remote execution, not a missing
/// publication: preserve the envelope in the source job and report its exact
/// lifecycle outcome instead of falling through to snapshot extraction.
fn validate_remote_wait_completion(response: &Value) -> Result<(), String> {
    let thread = response
        .get("thread")
        .and_then(Value::as_object)
        .ok_or_else(|| "remote wait response omitted thread evidence".to_string())?;
    let status = thread
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| "remote wait thread evidence omitted status".to_string())?;
    let Some(status_kind) = ryeos_state::objects::ThreadStatus::from_str_lossy(status) else {
        return Err(format!(
            "remote wait thread evidence reported unknown status '{status}'"
        ));
    };
    if status_kind == ryeos_state::objects::ThreadStatus::Completed {
        return Ok(());
    }

    let thread_id = thread
        .get("thread_id")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");
    let outcome_code = response
        .pointer("/result/outcome_code")
        .and_then(Value::as_str);
    let outcome = outcome_code
        .map(|code| format!(" with outcome_code '{code}'"))
        .unwrap_or_default();
    if status_kind.is_terminal() {
        Err(format!(
            "remote wait execution '{thread_id}' terminated with status '{status}'{outcome}"
        ))
    } else {
        Err(format!(
            "remote wait execution '{thread_id}' returned before terminal settlement with status '{status}'"
        ))
    }
}

/// Verify the remote's signed result attestation against the pinned remote
/// identity, the exact request this node signed and the requested item ref.
fn verify_remote_result(
    remote: &ResolvedRemote,
    body: &Value,
    request_digest: &str,
    item_ref: &str,
) -> Result<(), RemoteForwardError> {
    let pinned_key = remote.remote.pinned_signing_key().map_err(|error| {
        RemoteForwardError::ResultAttestationInvalid {
            reason: format!("remote has no valid pinned signing key: {error:#}"),
        }
    })?;
    crate::remote::result_attestation::verify(
        body,
        &remote.remote.principal_id,
        &pinned_key,
        request_digest,
        item_ref,
    )
    .map_err(|error| match error {
        ResultAttestationError::Missing => RemoteForwardError::ResultUnsigned,
        ResultAttestationError::Invalid(reason) => {
            RemoteForwardError::ResultAttestationInvalid { reason }
        }
    })
}

/// Errors from the unary forward pipeline.
#[derive(Debug, thiserror::Error)]
pub enum RemoteForwardError {
    /// The supplied destination policy cannot be projected into exact remote
    /// project authority.
    #[error("invalid remote execution policy: {message}")]
    ExecutionPolicyInvalid { message: String },
    /// Two independently admitted snapshot authorities disagree. This is an
    /// internal fail-closed integrity error, not a reason to select either
    /// mutable source.
    #[error("{authority} snapshot authority '{expected}' differs from pushed snapshot '{pushed}'")]
    SnapshotAuthorityMismatch {
        authority: &'static str,
        expected: String,
        pushed: String,
    },
    /// Durable sync job ledger failed before or during remote orchestration.
    #[error("sync job ledger failed: {0}")]
    JobLedgerFailed(String),
    /// Push phase failed.
    #[error("push failed: {0}")]
    PushFailed(String),
    /// Remote /execute failed.
    #[error("remote execute failed: {0}")]
    ExecuteFailed(String),
    /// The remote returned a result without a signed result attestation.
    #[error("remote result is unsigned; refusing it")]
    ResultUnsigned,
    /// The remote's result attestation does not prove this result for this
    /// request under the pinned remote key.
    #[error("remote result attestation refused: {reason}")]
    ResultAttestationInvalid { reason: String },
    /// A wait-mode execution promised a retained terminal project generation,
    /// but its authoritative execution envelope omitted that identity.
    #[error("remote result missing authoritative result_project_snapshot_hash")]
    MissingSnapshotHash,
    /// Pull found local workspace changes since push.
    #[error("local workspace conflict at '{path}' — local files changed since push")]
    PullLocalConflict { path: String },
    /// Pull saw a result without a snapshot hash.
    #[error("remote execution result missing snapshot_hash")]
    PullMissingSnapshotHash,
    /// Pull found a malformed remote snapshot.
    #[error("invalid remote snapshot: {message}")]
    PullInvalidRemoteSnapshot { message: String },
    /// Pull refused to apply an unrelated snapshot.
    #[error(
        "remote returned result snapshot '{result}' which is not a descendant of pushed snapshot '{pushed}' — refusing to apply"
    )]
    PullUnrelatedSnapshot { pushed: String, result: String },
    /// Pull phase failed unexpectedly.
    #[error("pull results failed: {0}")]
    PullFailed(String),
    /// The destination stopped while a streamed forward waited for its
    /// thread's terminal event. The sync job is left retryable for sync-job
    /// recovery; nothing was pulled.
    #[error("remote stream lost for sync job {job_id}: {detail}")]
    StreamLost { job_id: String, detail: String },
    /// The destination's signed read of a streamed forward's result was
    /// missing, refused, or its signature did not verify for the launch,
    /// thread, item and read this node bound. Nothing was pulled.
    #[error("remote stream result unattested for sync job {job_id}: {reason}")]
    StreamResultUnattested { job_id: String, reason: String },
}

impl RemoteForwardError {
    /// Machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ExecutionPolicyInvalid { .. } => "remote_execution_policy_invalid",
            Self::SnapshotAuthorityMismatch { .. } => "remote_snapshot_authority_mismatch",
            Self::JobLedgerFailed(_) => "remote_job_ledger_failed",
            Self::PushFailed(_) => "remote_push_failed",
            Self::ExecuteFailed(_) => "remote_execute_failed",
            Self::ResultUnsigned => "remote_result_unsigned",
            Self::ResultAttestationInvalid { .. } => "remote_result_attestation_invalid",
            Self::MissingSnapshotHash => "remote_missing_snapshot_hash",
            Self::PullLocalConflict { .. } => "remote_pull_local_conflict",
            Self::PullMissingSnapshotHash => "remote_pull_missing_snapshot_hash",
            Self::PullInvalidRemoteSnapshot { .. } => "remote_pull_invalid_snapshot",
            Self::PullUnrelatedSnapshot { .. } => "remote_pull_unrelated_snapshot",
            Self::PullFailed(_) => "remote_pull_failed",
            Self::StreamLost { .. } => crate::remote::stream_relay::LOST,
            Self::StreamResultUnattested { .. } => crate::remote::stream_relay::RESULT_UNATTESTED,
        }
    }
}

/// Validate the caller-side authority before any remote side effect.
///
/// `CurrentHead` is accepted only when the local admission boundary supplied
/// the exact generation it resolved. `CaptureLive` may omit that generation
/// because the shared forwarder performs the capture itself. A direct live
/// policy is never portable.
fn validate_forward_policy_authority(
    policy: &ExecutionPolicy,
    admitted_snapshot_hash: Option<&str>,
) -> Result<(), RemoteForwardError> {
    policy
        .validate()
        .map_err(|error| RemoteForwardError::ExecutionPolicyInvalid {
            message: format!("{error:#}"),
        })?;
    if policy.target != ExecutionTarget::Here {
        return Err(RemoteForwardError::ExecutionPolicyInvalid {
            message: "remote forwarding receives a destination-local policy; target must be `here`"
                .to_string(),
        });
    }
    match &policy.project {
        ProjectExecutionPolicy::Projectless => {
            if admitted_snapshot_hash.is_some() {
                return Err(RemoteForwardError::ExecutionPolicyInvalid {
                    message:
                        "projectless remote forwarding cannot carry project snapshot authority"
                            .to_string(),
                });
            }
        }
        ProjectExecutionPolicy::LiveDirect { .. } => {
            return Err(RemoteForwardError::ExecutionPolicyInvalid {
                message:
                    "remote forwarding requires pinned portable project authority, not live_direct"
                        .to_string(),
            });
        }
        ProjectExecutionPolicy::Pinned {
            source,
            realization,
            ..
        } => {
            if matches!(
                realization,
                PinnedRealization::Cow {
                    terminal_publication: TerminalPublication::AdvanceHead { .. }
                }
            ) {
                return Err(RemoteForwardError::ExecutionPolicyInvalid {
                    message: "remote advance-head publication requires destination-scoped delegated authority and is not supported in v1; use retain-result"
                        .to_string(),
                });
            }
            match source {
                PinnedSource::Snapshot { hash } => {
                    let admitted = admitted_snapshot_hash.ok_or_else(|| {
                        RemoteForwardError::ExecutionPolicyInvalid {
                            message: "snapshot remote forwarding requires exact locally admitted snapshot authority"
                                .to_string(),
                        }
                    })?;
                    if hash != admitted {
                        return Err(RemoteForwardError::SnapshotAuthorityMismatch {
                            authority: "execution-policy",
                            expected: hash.clone(),
                            pushed: admitted.to_string(),
                        });
                    }
                }
                PinnedSource::CurrentHead { .. } if admitted_snapshot_hash.is_none() => {
                    return Err(RemoteForwardError::ExecutionPolicyInvalid {
                        message: "current_head remote forwarding requires exact locally admitted snapshot authority"
                            .to_string(),
                    });
                }
                PinnedSource::CurrentHead { .. } | PinnedSource::CaptureLive { .. } => {}
            }
        }
    }
    Ok(())
}

/// Bind destination execution to the exact generation that the push phase
/// published. The remote never receives `current_head` or `capture_live`, so a
/// concurrent destination HEAD advance cannot change what executes.
fn bind_destination_execution_policy(
    policy: &ExecutionPolicy,
    admitted_snapshot_hash: Option<&str>,
    pushed_snapshot_hash: &str,
) -> Result<ExecutionPolicy, RemoteForwardError> {
    validate_forward_policy_authority(policy, admitted_snapshot_hash)?;
    if let Some(admitted) = admitted_snapshot_hash
        && admitted != pushed_snapshot_hash
    {
        return Err(RemoteForwardError::SnapshotAuthorityMismatch {
            authority: "local-admission",
            expected: admitted.to_string(),
            pushed: pushed_snapshot_hash.to_string(),
        });
    }

    let mut bound = policy.clone();
    if let ProjectExecutionPolicy::Pinned { source, .. } = &mut bound.project {
        *source = PinnedSource::Snapshot {
            hash: pushed_snapshot_hash.to_string(),
        };
    }
    bound
        .validate()
        .map_err(|error| RemoteForwardError::ExecutionPolicyInvalid {
            message: format!("pushed snapshot binding is invalid: {error:#}"),
        })?;
    Ok(bound)
}

/// The durable coordinates and the pinned state authority of one forward
/// operation, from its push to its end.
struct ForwardJob {
    job_id: String,
    attempt_id: String,
    authority: PinnedStateAuthority,
}

/// What the push phase established: the job, the pushed generation and the
/// destination policy bound to exactly that generation.
struct PushedForward {
    job: ForwardJob,
    push_result: PushResult,
    destination_policy: ExecutionPolicy,
}

/// Execute a unary remote forward: push → execute → pull/apply.
///
/// This is the single production implementation of the push/execute/pull
/// pipeline. Both the explicit `remote_execute` handler and the
/// `execute_mode` target-site forwarding call this function; the streamed
/// forward ([`execute_streaming_forward`]) shares its push and its pull/apply
/// and differs only in the execute step.
pub async fn execute_unary_forward(
    state: &std::sync::Arc<AppState>,
    client: &RemoteClient,
    req: RemoteForwardRequest<'_>,
) -> Result<RemoteForwardResult, RemoteForwardError> {
    let pushed = push_forward(state, client, &req).await?;
    let remote_result = execute_wait_step(state, client, &req, &pushed).await?;
    finish_forward(state, client, &req, pushed, remote_result).await
}

/// How long a streamed forward waits for the destination's health answer
/// after a dropped stream before it counts the destination as lost.
const STREAM_HEALTH_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Where a streamed forward sends its caller's frames.
pub struct RemoteStreamSink {
    /// The caller's `/execute/stream` frames.
    pub frames: tokio::sync::mpsc::UnboundedSender<ryeos_app::stream_envelope::RouteStreamEnvelope>,
}

/// Execute a streamed remote forward: the push and the pull/apply of
/// [`execute_unary_forward`], with an accepted-mode execute between them.
///
/// After the destination accepts the launch, the caller receives a stream
/// descriptor naming the destination thread's own signed event stream. This
/// node never opens that stream itself: the caller signs each open, and the
/// relay route co-signs and relays it (`remote::stream_relay`). When the
/// relayed stream carries the thread's terminal event, the caller receives a
/// second descriptor, the destination's signed read of the launch's result,
/// and signs it the same way. The forward verifies the destination's
/// signature over that answer, for the read, the launch and thread bound at
/// accept time and the item it sent, and only then pulls and applies exactly
/// as the unary forward does. An answer that does not verify fails the job
/// ([`RemoteForwardError::StreamResultUnattested`]) and nothing is pulled.
///
/// A destination that stops before the terminal event ends the forward with
/// [`RemoteForwardError::StreamLost`] and leaves the sync job retryable. A
/// caller that disconnects drops this future, leaving the job to sync-job
/// recovery exactly as an interrupted unary forward.
pub async fn execute_streaming_forward(
    state: &std::sync::Arc<AppState>,
    client: &RemoteClient,
    req: RemoteForwardRequest<'_>,
    sink: RemoteStreamSink,
) -> Result<RemoteForwardResult, RemoteForwardError> {
    // The destination launch is accepted: a policy that cannot be accepted
    // (a request-scoped run) is refused before anything is pushed.
    let mut accepted = req.execution_policy.clone();
    accepted.response = ryeos_app::execution_policy::ExecutionResponse::Accepted;
    accepted
        .validate()
        .map_err(|error| RemoteForwardError::ExecutionPolicyInvalid {
            message: format!("a streamed forward launches in accepted mode: {error:#}"),
        })?;
    let pushed = push_forward(state, client, &req).await?;
    let (launch_id, thread_id) = execute_accepted_step(state, client, &req, &pushed).await?;
    let job_id = pushed.job.job_id.clone();
    let uploaded = pushed.push_result.snapshot_hash.clone();

    let stream_path = match crate::handlers::threads_tail::thread_stream_path(
        &state.node_config.routes,
        &thread_id,
    ) {
        Ok(path) => path,
        Err(error) => {
            let message = format!("resolve the destination thread stream path: {error}");
            finish_sync_job_attempt_and_update_job(
                state,
                &pushed.job.attempt_id,
                FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "remote_streaming_failed".to_string(),
                    error: Some(message.clone()),
                    result: None,
                },
                &job_id,
                SyncJobUpdate {
                    state: SyncJobState::Retryable,
                    phase: "remote_streaming_failed".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![uploaded],
                    fetched_hashes: Vec::new(),
                    last_error: Some(message.clone()),
                    result: None,
                },
            )?;
            return Err(RemoteForwardError::JobLedgerFailed(message));
        }
    };

    let result_path =
        match crate::handlers::launch_result::result_path(&state.node_config.routes, &launch_id) {
            Ok(path) => path,
            Err(error) => {
                return Err(stream_lost(
                    state,
                    &pushed,
                    format!("resolve the destination launch result path: {error}"),
                ));
            }
        };

    let (binding, mut signals) =
        crate::remote::stream_relay::bind(crate::remote::stream_relay::NewBinding {
            job_id: &job_id,
            owner: req.acting_principal,
            target_site_id: &req.remote.remote.site_id,
            audience: client.audience(),
            base_url: client.base_url(),
            path: &stream_path,
            result_path: &result_path,
        });
    let descriptor = crate::remote::stream_relay::StreamDescriptor {
        job_id: job_id.clone(),
        target_site_id: req.remote.remote.site_id.clone(),
        audience: client.audience().to_owned(),
        thread_id: thread_id.clone(),
        transport: "sse".to_owned(),
        method: "GET".to_owned(),
        path: stream_path,
        follow: "thread".to_owned(),
        after: None,
        relay_path: crate::remote::stream_relay::RELAY_PATH.to_owned(),
    };
    // A caller that is gone drops this future at its next await; nothing
    // here keeps reading for it.
    let _ = sink.frames.send(descriptor.envelope());

    use crate::remote::stream_relay::RelaySignal;
    // A drop alone is the caller's to resume. Only a destination that no
    // longer answers ends the forward.
    let destination_answers = || async {
        match tokio::time::timeout(STREAM_HEALTH_PROBE_TIMEOUT, client.get_health()).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(format!("{error:#}")),
            Err(_) => Err("the destination did not answer its health probe".to_owned()),
        }
    };
    let lost = loop {
        match signals.recv().await {
            Some(RelaySignal::Terminal) => break None,
            Some(RelaySignal::Dropped) => match destination_answers().await {
                Ok(()) => continue,
                Err(detail) => break Some(detail),
            },
            Some(RelaySignal::Unreachable(detail)) => break Some(detail),
            // A result read cannot open before the terminal event.
            Some(RelaySignal::ResultFetched { .. } | RelaySignal::ResultRefused(_)) => continue,
            None => break Some("the stream binding ended".to_owned()),
        }
    };
    if let Some(detail) = lost {
        drop(binding);
        return Err(stream_lost(state, &pushed, detail));
    }

    // The terminal event arrived through the caller's own signed stream. The
    // result is read the same way: the caller signs the destination's result
    // read, this node co-signs and fetches it, and nothing is pulled until the
    // destination's signature over it verifies.
    crate::remote::stream_relay::open_result_read(&job_id);
    let result_descriptor = crate::remote::stream_relay::ResultDescriptor {
        job_id: job_id.clone(),
        target_site_id: req.remote.remote.site_id.clone(),
        audience: client.audience().to_owned(),
        launch_id: launch_id.clone(),
        thread_id: thread_id.clone(),
        method: "GET".to_owned(),
        path: result_path,
        relay_path: crate::remote::stream_relay::RELAY_PATH.to_owned(),
    };
    let _ = sink.frames.send(result_descriptor.envelope());
    let fetched = loop {
        match signals.recv().await {
            Some(RelaySignal::ResultFetched {
                body,
                request_digest,
            }) => break Ok((body, request_digest)),
            Some(RelaySignal::ResultRefused(reason)) => break Err(Ok(reason)),
            Some(RelaySignal::Unreachable(detail)) => break Err(Err(detail)),
            Some(RelaySignal::Terminal | RelaySignal::Dropped) => continue,
            None => break Err(Err("the stream binding ended".to_owned())),
        }
    };
    drop(binding);
    let (body, request_digest) = match fetched {
        Ok(fetched) => fetched,
        Err(Ok(reason)) => return Err(stream_result_unattested(state, &pushed, reason)),
        Err(Err(detail)) => return Err(stream_lost(state, &pushed, detail)),
    };
    let remote_result = match attested_launch_result(
        req.remote,
        body,
        &request_digest,
        &launch_id,
        &thread_id,
        req.item_ref,
    ) {
        Ok(remote_result) => remote_result,
        Err(reason) => return Err(stream_result_unattested(state, &pushed, reason)),
    };
    finish_forward(state, client, &req, pushed, remote_result).await
}

/// The destination's terminal envelope of a launch, once its signature
/// verifies under the remote key pinned by `remote configure` for exactly the
/// read this node co-signed, the launch and thread bound when the launch was
/// accepted, and the item this node sent. Only this envelope feeds a pull.
fn attested_launch_result(
    remote: &ResolvedRemote,
    body: Value,
    request_digest: &str,
    launch_id: &str,
    thread_id: &str,
    item_ref: &str,
) -> Result<Value, String> {
    let pinned_key = remote
        .remote
        .pinned_signing_key()
        .map_err(|error| format!("remote has no valid pinned signing key: {error:#}"))?;
    let item_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)
        .map(|canonical| canonical.to_string())
        .unwrap_or_else(|_| item_ref.to_owned());
    crate::remote::result_attestation::verify_launch_result(
        &body,
        &remote.remote.principal_id,
        &pinned_key,
        &crate::remote::result_attestation::LaunchResultBinding {
            request_digest,
            launch_id,
            thread_id,
            item_ref: &item_ref,
        },
    )
    .map_err(|error| error.to_string())?;
    Ok(body)
}

/// Settle a streamed forward whose result read did not verify: the attempt
/// and the job fail, and nothing is pulled.
fn stream_result_unattested(
    state: &std::sync::Arc<AppState>,
    pushed: &PushedForward,
    reason: String,
) -> RemoteForwardError {
    let job_id = pushed.job.job_id.clone();
    let message = format!(
        "{}: {reason}",
        crate::remote::stream_relay::RESULT_UNATTESTED
    );
    if let Err(error) = finish_sync_job_attempt_and_update_job(
        state,
        &pushed.job.attempt_id,
        FinishSyncJobAttempt {
            state: SyncJobAttemptState::Failed,
            phase: "remote_stream_result_unattested".to_string(),
            error: Some(message.clone()),
            result: None,
        },
        &job_id,
        SyncJobUpdate {
            state: SyncJobState::Failed,
            phase: "remote_stream_result_unattested".to_string(),
            roots: None,
            heads: None,
            uploaded_hashes: vec![pushed.push_result.snapshot_hash.clone()],
            fetched_hashes: Vec::new(),
            last_error: Some(message),
            result: None,
        },
    ) {
        return error;
    }
    RemoteForwardError::StreamResultUnattested { job_id, reason }
}

/// Settle a streamed forward whose destination stopped: the attempt fails and
/// the job is left retryable, the state sync-job recovery picks up.
fn stream_lost(
    state: &std::sync::Arc<AppState>,
    pushed: &PushedForward,
    detail: String,
) -> RemoteForwardError {
    let job_id = pushed.job.job_id.clone();
    let message = format!("{}: {detail}", crate::remote::stream_relay::LOST);
    if let Err(error) = finish_sync_job_attempt_and_update_job(
        state,
        &pushed.job.attempt_id,
        FinishSyncJobAttempt {
            state: SyncJobAttemptState::Failed,
            phase: "remote_stream_lost".to_string(),
            error: Some(message.clone()),
            result: None,
        },
        &job_id,
        SyncJobUpdate {
            state: SyncJobState::Retryable,
            phase: "remote_stream_lost".to_string(),
            roots: None,
            heads: None,
            uploaded_hashes: vec![pushed.push_result.snapshot_hash.clone()],
            fetched_hashes: Vec::new(),
            last_error: Some(message),
            result: None,
        },
    ) {
        return error;
    }
    RemoteForwardError::StreamLost { job_id, detail }
}

/// The streamed execute step: one accepted `/execute/launch` whose signed
/// envelope (launch id and thread id) is verified before the thread id is
/// used. Returns the launch id and the destination thread id.
async fn execute_accepted_step(
    state: &std::sync::Arc<AppState>,
    client: &RemoteClient,
    req: &RemoteForwardRequest<'_>,
    pushed: &PushedForward,
) -> Result<(String, String), RemoteForwardError> {
    let PushedForward {
        job: ForwardJob {
            job_id, attempt_id, ..
        },
        push_result,
        destination_policy,
    } = pushed;
    let fail = |phase: &str, message: &str| {
        finish_sync_job_attempt_and_update_job(
            state,
            attempt_id,
            FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: phase.to_string(),
                error: Some(message.to_owned()),
                result: None,
            },
            job_id,
            SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: phase.to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                fetched_hashes: Vec::new(),
                last_error: Some(message.to_owned()),
                result: None,
            },
        )
    };

    let mut accepted_policy = destination_policy.clone();
    accepted_policy.response = ryeos_app::execution_policy::ExecutionResponse::Accepted;
    if let Err(error) = accepted_policy.validate() {
        let message = format!("accepted destination policy is invalid: {error:#}");
        fail("remote_execute_failed", &message)?;
        return Err(RemoteForwardError::ExecutionPolicyInvalid { message });
    }
    let launch_id = format!("L-{}", uuid::Uuid::new_v4().simple());
    let response = match client
        .execute_accepted_attested(
            req.item_ref,
            req.ref_bindings,
            (!matches!(
                &accepted_policy.project,
                ryeos_app::execution_policy::ProjectExecutionPolicy::Projectless
            ))
            .then_some(req.remote_project_path),
            &req.parameters,
            req.call,
            &accepted_policy,
            &launch_id,
            req.remote_owner,
        )
        .await
    {
        Ok(response) => response,
        Err(error) => {
            let message = format!("{error:#}");
            fail("remote_execute_failed", &message)?;
            return Err(RemoteForwardError::ExecuteFailed(message));
        }
    };
    if let Err(error) = verify_remote_result(
        req.remote,
        &response.body,
        &response.request_digest,
        req.item_ref,
    ) {
        fail("remote_result_unverified", &error.to_string())?;
        return Err(error);
    }
    let thread_id = response
        .body
        .get("thread_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            RemoteForwardError::ExecuteFailed("accepted launch omitted its thread id".to_owned())
        })?;
    update_sync_job(
        state,
        job_id,
        SyncJobUpdate {
            state: SyncJobState::Running,
            phase: "remote_streaming".to_string(),
            roots: Some(vec![push_result.snapshot_hash.clone()]),
            heads: None,
            uploaded_hashes: vec![push_result.snapshot_hash.clone()],
            fetched_hashes: Vec::new(),
            last_error: None,
            result: Some(serde_json::json!({
                "launch_id": launch_id,
                "thread_id": thread_id,
            })),
        },
    )?;
    Ok((launch_id, thread_id))
}

/// Validate the forward, open its sync job and push the project generation
/// the destination executes.
async fn push_forward(
    state: &std::sync::Arc<AppState>,
    client: &RemoteClient,
    req: &RemoteForwardRequest<'_>,
) -> Result<PushedForward, RemoteForwardError> {
    validate_forward_policy_authority(req.execution_policy, req.source_snapshot_hash)?;

    // Capture one descriptor-bound state authority for the complete
    // push/execute/pull pipeline. CAS and recovery handles below must all be
    // derived from this capture; no phase independently reopens runtime paths.
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())
        .map_err(|err| RemoteForwardError::JobLedgerFailed(format!("{err:#}")))?;
    let job_id = format!("remote-execute:{}", uuid::Uuid::new_v4());
    let attempt_id = format!("remote-execute-attempt:{}", uuid::Uuid::new_v4());
    record_sync_job(
        state,
        &NewSyncJob {
            job_id: job_id.clone(),
            operation_type: "remote_execute".to_string(),
            operation: serde_json::json!({
                "schema": 1,
                "operation_type": "remote_execute",
                "acting_principal": req.acting_principal,
                "target_site_id": req.remote.remote.site_id,
                "item_ref": req.item_ref,
                "ref_bindings": req.ref_bindings,
                "source_snapshot_hash": req.source_snapshot_hash,
                "remote_project_path": req.remote_project_path,
            }),
            peer: Some(client.base_url().to_string()),
            roots: Vec::new(),
            heads: Vec::new(),
            max_attempts: 1,
        },
    )?;
    record_sync_job_attempt(
        state,
        &NewSyncJobAttempt {
            attempt_id: attempt_id.clone(),
            job_id: job_id.clone(),
            worker_id: Some("remote-forward".to_string()),
            phase: "push_uploading".to_string(),
        },
    )?;
    update_sync_job(
        state,
        &job_id,
        SyncJobUpdate {
            state: SyncJobState::Running,
            phase: "push_uploading".to_string(),
            roots: None,
            heads: None,
            uploaded_hashes: Vec::new(),
            fetched_hashes: Vec::new(),
            last_error: None,
            result: None,
        },
    )?;

    // 1. Push project (or no-project user-space-only push).
    let push_result = match (req.source_snapshot_hash, req.local_project_path) {
        (Some(snapshot_hash), _) => push_snapshot_generation(
            client,
            &authority,
            snapshot_hash,
            req.remote_project_path,
            required_project_name(req.project_name)?,
            req.remote_owner,
        )
        .await
        .map_err(|e| {
            let message = format!("{e:#}");
            let _ = finish_sync_job_attempt_and_update_job(
                state,
                &attempt_id,
                FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "push_failed".to_string(),
                    error: Some(message.clone()),
                    result: None,
                },
                &job_id,
                SyncJobUpdate {
                    state: SyncJobState::Failed,
                    phase: "push_failed".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: Vec::new(),
                    fetched_hashes: Vec::new(),
                    last_error: Some(message.clone()),
                    result: None,
                },
            );
            RemoteForwardError::PushFailed(message)
        })?,
        (None, Some(proj_path)) => push_project(
            client,
            state,
            &authority,
            proj_path,
            required_project_name(req.project_name)?,
            req.remote_ignore,
            req.remote_owner,
        )
        .await
        .map_err(|e| {
            let message = format!("{e:#}");
            let _ = finish_sync_job_attempt_and_update_job(
                state,
                &attempt_id,
                FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "push_failed".to_string(),
                    error: Some(message.clone()),
                    result: None,
                },
                &job_id,
                SyncJobUpdate {
                    state: SyncJobState::Failed,
                    phase: "push_failed".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: Vec::new(),
                    fetched_hashes: Vec::new(),
                    last_error: Some(message.clone()),
                    result: None,
                },
            );
            RemoteForwardError::PushFailed(message)
        })?,
        (None, None) => {
            // --no-project mode: push user space only.
            let transfer_ignore = state
                .ignore_matcher
                .union(req.remote_ignore)
                .map_err(|error| RemoteForwardError::PushFailed(format!("{error:#}")))?;
            match push_no_project(&authority, client, &transfer_ignore, req.remote_owner).await {
                Ok(value) => value,
                Err(err) => {
                    let _ = finish_sync_job_attempt_and_update_job(
                        state,
                        &attempt_id,
                        FinishSyncJobAttempt {
                            state: SyncJobAttemptState::Failed,
                            phase: "push_failed".to_string(),
                            error: Some(err.to_string()),
                            result: None,
                        },
                        &job_id,
                        SyncJobUpdate {
                            state: SyncJobState::Failed,
                            phase: "push_failed".to_string(),
                            roots: None,
                            heads: None,
                            uploaded_hashes: Vec::new(),
                            fetched_hashes: Vec::new(),
                            last_error: Some(err.to_string()),
                            result: None,
                        },
                    );
                    return Err(err);
                }
            }
        }
    };

    let destination_policy = match bind_destination_execution_policy(
        req.execution_policy,
        req.source_snapshot_hash,
        &push_result.snapshot_hash,
    ) {
        Ok(policy) => policy,
        Err(error) => {
            let message = error.to_string();
            finish_sync_job_attempt_and_update_job(
                state,
                &attempt_id,
                FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "snapshot_authority_failed".to_string(),
                    error: Some(message.clone()),
                    result: None,
                },
                &job_id,
                SyncJobUpdate {
                    state: SyncJobState::Failed,
                    phase: "snapshot_authority_failed".to_string(),
                    roots: Some(vec![push_result.snapshot_hash.clone()]),
                    heads: None,
                    uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                    fetched_hashes: Vec::new(),
                    last_error: Some(message),
                    result: None,
                },
            )?;
            return Err(error);
        }
    };

    update_sync_job(
        state,
        &job_id,
        SyncJobUpdate {
            state: SyncJobState::Running,
            phase: "remote_execute".to_string(),
            roots: Some(vec![push_result.snapshot_hash.clone()]),
            heads: None,
            uploaded_hashes: vec![push_result.snapshot_hash.clone()],
            fetched_hashes: Vec::new(),
            last_error: None,
            result: None,
        },
    )?;

    Ok(PushedForward {
        job: ForwardJob {
            job_id,
            attempt_id,
            authority,
        },
        push_result,
        destination_policy,
    })
}

/// The unary execute step: one wait-mode `/execute` whose signed result is
/// verified before anything in it is read.
async fn execute_wait_step(
    state: &std::sync::Arc<AppState>,
    client: &RemoteClient,
    req: &RemoteForwardRequest<'_>,
    pushed: &PushedForward,
) -> Result<Value, RemoteForwardError> {
    let PushedForward {
        job: ForwardJob {
            job_id, attempt_id, ..
        },
        push_result,
        destination_policy,
    } = pushed;
    // 2. Execute on the remote against the exact snapshot published above.
    let remote_response = match client
        .execute_with_options(
            req.item_ref,
            req.ref_bindings,
            (!matches!(
                &destination_policy.project,
                ryeos_app::execution_policy::ProjectExecutionPolicy::Projectless
            ))
            .then_some(req.remote_project_path),
            &req.parameters,
            req.call,
            &destination_policy,
            req.remote_owner,
        )
        .await
    {
        Ok(value) => value,
        Err(e) => {
            let message = format!("{e:#}");
            finish_sync_job_attempt_and_update_job(
                state,
                &attempt_id,
                FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "remote_execute_failed".to_string(),
                    error: Some(message.clone()),
                    result: None,
                },
                &job_id,
                SyncJobUpdate {
                    state: SyncJobState::Failed,
                    phase: "remote_execute_failed".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                    fetched_hashes: Vec::new(),
                    last_error: Some(message.clone()),
                    result: None,
                },
            )?;
            return Err(RemoteForwardError::ExecuteFailed(message));
        }
    };

    // 2b. Nothing in the result is read before the remote's signature over
    // it, this exact request and the requested item ref verifies under the
    // key pinned by `remote configure`.
    if let Err(error) = verify_remote_result(
        req.remote,
        &remote_response.body,
        &remote_response.request_digest,
        req.item_ref,
    ) {
        let message = error.to_string();
        finish_sync_job_attempt_and_update_job(
            state,
            &attempt_id,
            FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "remote_result_unverified".to_string(),
                error: Some(message.clone()),
                result: None,
            },
            &job_id,
            SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: "remote_result_unverified".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                fetched_hashes: Vec::new(),
                last_error: Some(message),
                result: None,
            },
        )?;
        return Err(error);
    }
    let remote_result = remote_response.body;
    Ok(remote_result)
}

/// Settle a forward from the destination's terminal execution envelope:
/// require its successful completion, then pull and apply the result
/// generation when the policy asked for one.
async fn finish_forward(
    state: &std::sync::Arc<AppState>,
    client: &RemoteClient,
    req: &RemoteForwardRequest<'_>,
    pushed: PushedForward,
    remote_result: Value,
) -> Result<RemoteForwardResult, RemoteForwardError> {
    let PushedForward {
        job:
            ForwardJob {
                job_id,
                attempt_id,
                authority,
            },
        push_result,
        destination_policy,
    } = pushed;
    if let Err(message) = validate_remote_wait_completion(&remote_result) {
        finish_sync_job_attempt_and_update_job(
            state,
            &attempt_id,
            FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "remote_execute_failed".to_string(),
                error: Some(message.clone()),
                result: Some(remote_result.clone()),
            },
            &job_id,
            SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: "remote_execute_failed".to_string(),
                roots: Some(vec![push_result.snapshot_hash.clone()]),
                heads: None,
                uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                fetched_hashes: Vec::new(),
                last_error: Some(message.clone()),
                result: Some(remote_result.clone()),
            },
        )?;
        return Err(RemoteForwardError::ExecuteFailed(message));
    }

    // Read-only and discard executions intentionally produce no terminal
    // project generation. Their remote result is already complete; requiring
    // a synthetic snapshot here would silently strengthen the selected
    // publication contract.
    if !requests_terminal_project_generation(&destination_policy) {
        let completed_result = serde_json::json!({
            "project_generation": "not_requested",
        });
        finish_sync_job_attempt_and_update_job(
            state,
            &attempt_id,
            FinishSyncJobAttempt {
                state: SyncJobAttemptState::Completed,
                phase: "completed_without_pull".to_string(),
                error: None,
                result: Some(completed_result.clone()),
            },
            &job_id,
            SyncJobUpdate {
                state: SyncJobState::Completed,
                phase: "completed_without_pull".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                fetched_hashes: Vec::new(),
                last_error: None,
                result: Some(completed_result),
            },
        )?;
        return Ok(RemoteForwardResult {
            job_id,
            remote_result,
            push_summary: PushSummary {
                pushed_snapshot_hash: push_result.snapshot_hash,
                tree_entries: push_result.tree_entries,
                blobs_uploaded: push_result.blobs_uploaded,
                blobs_skipped: push_result.blobs_skipped,
            },
            result_snapshot_hash: None,
            pull_summary: None,
        });
    }

    // 3. Extract the explicitly requested result snapshot hash.
    let remote_thread_id = remote_result
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let (Some(result_snapshot_hash), Some(remote_thread_id)) =
        (extract_snapshot_hash(&remote_result), remote_thread_id)
    else {
        finish_sync_job_attempt_and_update_job(
            state,
            &attempt_id,
            FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "missing_snapshot_hash".to_string(),
                error: Some("remote result missing snapshot hash".to_string()),
                result: Some(remote_result.clone()),
            },
            &job_id,
            SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: "missing_snapshot_hash".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                fetched_hashes: Vec::new(),
                last_error: Some("remote result missing snapshot hash".to_string()),
                result: Some(remote_result.clone()),
            },
        )?;
        return Err(RemoteForwardError::MissingSnapshotHash);
    };
    update_sync_job(
        state,
        &job_id,
        SyncJobUpdate {
            state: SyncJobState::Running,
            phase: "pull_results".to_string(),
            roots: None,
            heads: Some(vec![result_snapshot_hash.clone()]),
            uploaded_hashes: vec![push_result.snapshot_hash.clone()],
            fetched_hashes: vec![result_snapshot_hash.clone()],
            last_error: None,
            result: None,
        },
    )?;

    // 4. Pull results and apply to local workspace. The result snapshot is
    // read under the remote execution thread that produced it.
    let read_root = crate::objects_read_scope::ReadRoot::ThreadResult {
        thread_id: remote_thread_id,
    };
    let pull_result = pull_results(
        client,
        &read_root,
        &authority,
        &push_result.snapshot_hash,
        &result_snapshot_hash,
        req.local_project_path,
        &push_result.tree,
    )
    .await
    .map_err(|e| {
        let err = match e {
            PullResultsError::LocalConflict(path) => RemoteForwardError::PullLocalConflict { path },
            PullResultsError::LocalConflicts { conflicts, .. } => {
                RemoteForwardError::PullLocalConflict {
                    path: conflicts
                        .first()
                        .map(|conflict| conflict.path.clone())
                        .unwrap_or_default(),
                }
            }
            PullResultsError::MissingSnapshotHash => RemoteForwardError::PullMissingSnapshotHash,
            PullResultsError::InvalidRemoteSnapshot(message) => {
                RemoteForwardError::PullInvalidRemoteSnapshot { message }
            }
            PullResultsError::UnrelatedSnapshot { pushed, result } => {
                RemoteForwardError::PullUnrelatedSnapshot { pushed, result }
            }
            PullResultsError::RecoveryRequired(message)
            | PullResultsError::RollbackIncomplete(message) => {
                RemoteForwardError::PullFailed(message)
            }
            PullResultsError::Other(e) => RemoteForwardError::PullFailed(format!("{e:#}")),
        };
        let _ = finish_sync_job_attempt_and_update_job(
            state,
            &attempt_id,
            FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "pull_results_failed".to_string(),
                error: Some(err.to_string()),
                result: Some(remote_result.clone()),
            },
            &job_id,
            SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: "pull_results_failed".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![push_result.snapshot_hash.clone()],
                fetched_hashes: vec![result_snapshot_hash.clone()],
                last_error: Some(err.to_string()),
                result: Some(remote_result.clone()),
            },
        );
        err
    })?;

    let completed_result = serde_json::json!({
        "snapshot_hash": pull_result.snapshot_hash,
        "cas_objects_fetched": pull_result.cas_objects_fetched,
        "files_updated": pull_result.files_updated,
        "files_deleted": pull_result.files_deleted,
    });
    finish_sync_job_attempt_and_update_job(
        state,
        &attempt_id,
        FinishSyncJobAttempt {
            state: SyncJobAttemptState::Completed,
            phase: "completed".to_string(),
            error: None,
            result: Some(completed_result.clone()),
        },
        &job_id,
        SyncJobUpdate {
            state: SyncJobState::Completed,
            phase: "completed".to_string(),
            roots: None,
            heads: None,
            uploaded_hashes: vec![push_result.snapshot_hash.clone()],
            fetched_hashes: vec![result_snapshot_hash.clone()],
            last_error: None,
            result: Some(completed_result),
        },
    )?;

    Ok(RemoteForwardResult {
        job_id,
        remote_result,
        push_summary: PushSummary {
            pushed_snapshot_hash: push_result.snapshot_hash,
            tree_entries: push_result.tree_entries,
            blobs_uploaded: push_result.blobs_uploaded,
            blobs_skipped: push_result.blobs_skipped,
        },
        result_snapshot_hash: Some(result_snapshot_hash),
        pull_summary: Some(PullSummary {
            snapshot_hash: pull_result.snapshot_hash,
            cas_objects_fetched: pull_result.cas_objects_fetched,
            files_updated: pull_result.files_updated,
            files_deleted: pull_result.files_deleted,
        }),
    })
}

fn record_sync_job(
    state: &std::sync::Arc<AppState>,
    job: &NewSyncJob,
) -> Result<(), RemoteForwardError> {
    state
        .state_store
        .with_state_db(|db| db.create_sync_job(job))
        .map(|_| ())
        .map_err(|err| RemoteForwardError::JobLedgerFailed(format!("{err:#}")))
}

fn record_sync_job_attempt(
    state: &std::sync::Arc<AppState>,
    attempt: &NewSyncJobAttempt,
) -> Result<(), RemoteForwardError> {
    state
        .state_store
        .with_state_db(|db| db.create_sync_job_attempt(attempt))
        .map(|_| ())
        .map_err(|err| RemoteForwardError::JobLedgerFailed(format!("{err:#}")))
}

fn finish_sync_job_attempt_and_update_job(
    state: &std::sync::Arc<AppState>,
    attempt_id: &str,
    finish: FinishSyncJobAttempt,
    job_id: &str,
    update: SyncJobUpdate,
) -> Result<(), RemoteForwardError> {
    state
        .state_store
        .with_state_db(|db| {
            db.finish_sync_job_attempt_and_update_job(attempt_id, &finish, job_id, &update)
        })
        .map_err(|err| RemoteForwardError::JobLedgerFailed(format!("{err:#}")))
}

fn update_sync_job(
    state: &std::sync::Arc<AppState>,
    job_id: &str,
    update: SyncJobUpdate,
) -> Result<(), RemoteForwardError> {
    state
        .state_store
        .with_state_db(|db| db.update_sync_job(job_id, &update))
        .map_err(|err| RemoteForwardError::JobLedgerFailed(format!("{err:#}")))
}

/// --no-project mode: push user space only (no project ingest).
///
/// This is extracted from the inline push logic in `remote_execute.rs`.
/// It creates an empty project tree and uploads it.
async fn push_no_project(
    authority: &PinnedStateAuthority,
    client: &RemoteClient,
    remote_ignore: &IgnoreMatcher,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<PushResult, RemoteForwardError> {
    use crate::remote::push::{
        collect_snapshot_upload_hashes, finish_staged_roots, upload_missing,
    };

    let local_cas = authority
        .cas_store()
        .map_err(|e| RemoteForwardError::PushFailed(format!("open pinned CAS: {e:#}")))?;
    let recovery = authority
        .require_recovery()
        .map_err(|e| RemoteForwardError::PushFailed(format!("open pinned recovery: {e:#}")))?;
    let mut staged_roots = {
        let guard = authority
            .acquire_shared_guard()
            .map_err(|e| RemoteForwardError::PushFailed(format!("acquire CAS guard: {e:#}")))?;
        recovery
            .begin_staged_cas_roots_admitted(&guard, "remote-forward-no-project")
            .map_err(|e| RemoteForwardError::PushFailed(format!("stage CAS roots: {e:#}")))?
    };

    let operation: anyhow::Result<PushResult> = async {
        let empty_tree = ryeos_state::objects::ProjectTree {
            files: std::collections::BTreeMap::new(),
        };
        let tree_hash = {
            let guard = authority.acquire_shared_guard()?;
            staged_roots.store_object_admitted(&guard, &local_cas, &empty_tree.to_value())?
        };

        let upload_session = client
            .objects_put(None, &PushedProject::NoProject, &[], &[], expected_owner)
            .await?;

        let snapshot = ryeos_state::objects::ProjectSnapshot {
            project_tree_hash: tree_hash.clone(),
            effective_policy_hash: {
                let policy = no_project_snapshot_policy(remote_ignore)?;
                let guard = authority.acquire_shared_guard()?;
                staged_roots.store_object_admitted(&guard, &local_cas, &policy.to_value())?
            },
            message: None,
            parent_hashes: upload_session
                .expected_previous_hash
                .iter()
                .cloned()
                .collect(),
            created_at: lillux::time::iso8601_now(),
            source: "push-no-project".to_string(),
        };
        let (snapshot_hash, upload_closure) = {
            let guard = authority.acquire_shared_guard()?;
            let snapshot_hash =
                staged_roots.store_object_admitted(&guard, &local_cas, &snapshot.to_value())?;
            let upload_closure = collect_snapshot_upload_hashes(
                &local_cas,
                &snapshot_hash,
                upload_session.expected_previous_hash.as_deref(),
            )?;
            staged_roots.protect_cas_closure_admitted(
                &guard,
                upload_closure.object_hashes.iter().map(String::as_str),
                upload_closure.blob_hashes.iter().map(String::as_str),
            )?;
            (snapshot_hash, upload_closure)
        };
        let upload = upload_missing(
            client,
            &local_cas,
            &upload_closure,
            &snapshot_hash,
            &PushedProject::NoProject,
            upload_session,
            expected_owner,
        )
        .await?;

        client
            .push_head(
                &PushedProject::NoProject,
                &snapshot_hash,
                &upload.staging_id,
                upload.expected_previous_hash.as_deref(),
                expected_owner,
            )
            .await?;

        Ok(PushResult {
            snapshot_hash,
            tree_hash,
            tree: empty_tree,
            tree_entries: 0,
            blobs_uploaded: upload.uploaded,
            blobs_skipped: upload.skipped,
        })
    }
    .await;

    finish_staged_roots(authority, &mut staged_roots, operation)
        .map_err(|e| RemoteForwardError::PushFailed(format!("{e:#}")))
}

/// The project name a project push needs; a project push without one is a
/// caller bug, refused before anything is uploaded.
fn required_project_name(
    name: Option<&ryeos_state::project_identity::ProjectName>,
) -> Result<&ryeos_state::project_identity::ProjectName, RemoteForwardError> {
    name.ok_or_else(|| {
        RemoteForwardError::PushFailed("a project push needs the bound project name".to_owned())
    })
}

fn no_project_snapshot_policy(
    remote_ignore: &IgnoreMatcher,
) -> anyhow::Result<ryeos_state::objects::ProjectSnapshotPolicy> {
    ryeos_state::objects::ProjectSnapshotPolicy::from_matcher(
        ryeos_state::project_sync::ProjectSyncScope::FullProject,
        remote_ignore,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::execution_policy::{ChildProjectPolicy, ExecutionResponse, ProjectCaptureScope};
    use ryeos_node_runtime::identity::NodeIdentity;

    fn pinned_policy(source: PinnedSource, realization: PinnedRealization) -> ExecutionPolicy {
        ExecutionPolicy {
            project: ProjectExecutionPolicy::Pinned {
                source,
                realization,
                child_policy: ChildProjectPolicy::Inherit,
            },
            ..ExecutionPolicy::projectless(ExecutionResponse::Wait)
        }
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(
            RemoteForwardError::ExecutionPolicyInvalid {
                message: "x".into()
            }
            .code(),
            "remote_execution_policy_invalid"
        );
        assert_eq!(
            RemoteForwardError::SnapshotAuthorityMismatch {
                authority: "test",
                expected: "a".into(),
                pushed: "b".into(),
            }
            .code(),
            "remote_snapshot_authority_mismatch"
        );
        assert_eq!(
            RemoteForwardError::JobLedgerFailed("x".into()).code(),
            "remote_job_ledger_failed"
        );
        assert_eq!(
            RemoteForwardError::PushFailed("x".into()).code(),
            "remote_push_failed"
        );
        assert_eq!(
            RemoteForwardError::ExecuteFailed("x".into()).code(),
            "remote_execute_failed"
        );
        assert_eq!(
            RemoteForwardError::ResultUnsigned.code(),
            "remote_result_unsigned"
        );
        assert_eq!(
            RemoteForwardError::ResultAttestationInvalid { reason: "x".into() }.code(),
            "remote_result_attestation_invalid"
        );
        assert_eq!(
            RemoteForwardError::MissingSnapshotHash.code(),
            "remote_missing_snapshot_hash"
        );
        assert_eq!(
            RemoteForwardError::PullLocalConflict { path: "x".into() }.code(),
            "remote_pull_local_conflict"
        );
        assert_eq!(
            RemoteForwardError::PullMissingSnapshotHash.code(),
            "remote_pull_missing_snapshot_hash"
        );
        assert_eq!(
            RemoteForwardError::PullInvalidRemoteSnapshot {
                message: "x".into()
            }
            .code(),
            "remote_pull_invalid_snapshot"
        );
        assert_eq!(
            RemoteForwardError::PullUnrelatedSnapshot {
                pushed: "a".into(),
                result: "b".into(),
            }
            .code(),
            "remote_pull_unrelated_snapshot"
        );
        assert_eq!(
            RemoteForwardError::PullFailed("x".into()).code(),
            "remote_pull_failed"
        );
        assert_eq!(
            RemoteForwardError::StreamLost {
                job_id: "remote-execute:1".into(),
                detail: "x".into(),
            }
            .code(),
            "remote_stream_lost"
        );
    }

    /// A native-runtime item refuses a foreign site at dispatch ("remote
    /// execution not yet supported for native runtimes"). A forward must
    /// never reach that refusal: the destination runs the item as its own
    /// local launch. The forward's policy can only name `here`, the bound
    /// destination policy stays `here`, and the body of both execute steps
    /// (wait and accepted) carries no site, so the destination's admission
    /// derives no target site for its dispatch.
    #[test]
    fn a_forwarded_native_runtime_run_reaches_the_destination_dispatch_as_a_local_launch() {
        let mut foreign = ExecutionPolicy::projectless(ExecutionResponse::Wait);
        foreign.target = ExecutionTarget::Site {
            site_id: "site:elsewhere".into(),
        };
        assert!(matches!(
            validate_forward_policy_authority(&foreign, None),
            Err(RemoteForwardError::ExecutionPolicyInvalid { .. })
        ));

        let local = ExecutionPolicy::projectless(ExecutionResponse::Wait);
        let bound = bind_destination_execution_policy(&local, None, &"a".repeat(64)).unwrap();
        assert_eq!(bound.target, ExecutionTarget::Here);

        for response in [ExecutionResponse::Wait, ExecutionResponse::Accepted] {
            let mut policy = bound.clone();
            policy.response = response;
            let body = RemoteClient::forward_execute_body(
                "tool:test/native",
                &BTreeMap::new(),
                None,
                &serde_json::json!({}),
                None,
                &policy,
                None,
            )
            .unwrap();
            assert!(body.get("target_site_id").is_none(), "{body}");
            let carried: ExecutionPolicy =
                serde_json::from_value(body["execution_policy"].clone()).unwrap();
            assert_eq!(carried.target, ExecutionTarget::Here, "{body}");
            let destination_dispatch_site = match carried.target {
                ExecutionTarget::Here => None,
                ExecutionTarget::Site { site_id } => Some(site_id),
            };
            assert_eq!(destination_dispatch_site, None);
        }
    }

    fn pinned_destination(dir: &std::path::Path) -> (NodeIdentity, ResolvedRemote) {
        use base64::Engine as _;
        use lillux::crypto::EncodePrivateKey;
        let key = lillux::crypto::SigningKey::from_bytes(&[41; 32]);
        let pem = key.to_pkcs8_pem(Default::default()).unwrap();
        let path = dir.join("destination.pem");
        std::fs::write(&path, pem.as_bytes()).unwrap();
        let identity = NodeIdentity::load(&path).unwrap();
        let remote = ResolvedRemote {
            remote: crate::remote::config::RemoteConfig {
                name: "destination".into(),
                url: Some("https://destination.example".into()),
                reachability: Default::default(),
                principal_id: identity.principal_id(),
                signing_key: format!(
                    "ed25519:{}",
                    base64::engine::general_purpose::STANDARD
                        .encode(identity.verifying_key().as_bytes())
                ),
                site_id: identity.site_id(),
                vault_fingerprint: "sha256:test".into(),
                ingest_ignore: None,
                project_bindings: std::collections::HashMap::new(),
            },
            config_key: "destination".into(),
        };
        (identity, remote)
    }

    /// An unsigned or tampered terminal read never reaches the pull: only a
    /// launch result signed by the pinned destination key for this read,
    /// launch, thread and item becomes the envelope `finish_forward` pulls
    /// from.
    #[test]
    fn a_tampered_unsigned_terminal_read_is_refused_by_pull() {
        let dir = tempfile::tempdir().unwrap();
        let (destination, remote) = pinned_destination(dir.path());
        let launch = "L-0123456789abcdef0123456789abcdef";
        let request = "1".repeat(64);
        let item = "tool:test/run";
        let read = |hash: &str| {
            serde_json::json!({
                "launch_id": launch,
                "thread_id": "T-1",
                "thread": {"thread_id": "T-1", "status": "completed"},
                "result": {"outcome_code": "success", "result": null},
                "result_project_snapshot_hash": hash,
            })
        };
        let verify =
            |body: Value| attested_launch_result(&remote, body, &request, launch, "T-1", item);

        // An unsigned thread read, as `threads.get` would answer it.
        assert!(verify(read(&"f".repeat(64))).is_err());

        // A signed read whose snapshot hash was swapped after signing.
        let mut signed = read(&"a".repeat(64));
        crate::remote::result_attestation::attest_launch_result(
            &mut signed,
            &destination,
            &crate::remote::result_attestation::LaunchResultBinding {
                request_digest: &request,
                launch_id: launch,
                thread_id: "T-1",
                item_ref: item,
            },
        )
        .unwrap();
        let mut tampered = signed.clone();
        tampered["result_project_snapshot_hash"] = Value::String("f".repeat(64));
        assert!(verify(tampered).is_err());

        // The signed read itself feeds the pull, with the snapshot it names.
        let envelope = verify(signed).unwrap();
        assert_eq!(extract_snapshot_hash(&envelope), Some("a".repeat(64)));
        assert!(validate_remote_wait_completion(&envelope).is_ok());
    }

    #[test]
    fn error_display_includes_context() {
        let e = RemoteForwardError::PushFailed("connection refused".into());
        assert!(e.to_string().contains("push failed"), "got: {e}");
        assert!(e.to_string().contains("connection refused"), "got: {e}");

        let e = RemoteForwardError::ExecuteFailed("502 Bad Gateway".into());
        assert!(e.to_string().contains("remote execute failed"), "got: {e}");

        let e = RemoteForwardError::PullFailed("conflict at /foo".into());
        assert!(e.to_string().contains("pull results failed"), "got: {e}");
    }

    #[test]
    fn push_summary_fields() {
        let s = PushSummary {
            pushed_snapshot_hash: "snap".into(),
            tree_entries: 3,
            blobs_uploaded: 2,
            blobs_skipped: 1,
        };
        assert_eq!(s.pushed_snapshot_hash, "snap");
        assert_eq!(s.tree_entries, 3);
        assert_eq!(s.blobs_uploaded, 2);
        assert_eq!(s.blobs_skipped, 1);
    }

    #[test]
    fn pull_summary_fields() {
        let s = PullSummary {
            snapshot_hash: "snap".into(),
            cas_objects_fetched: 5,
            files_updated: 3,
            files_deleted: 1,
        };
        assert_eq!(s.snapshot_hash, "snap");
        assert_eq!(s.cas_objects_fetched, 5);
        assert_eq!(s.files_updated, 3);
        assert_eq!(s.files_deleted, 1);
    }

    #[test]
    fn projectless_push_captures_the_effective_source_target_policy() {
        let transfer_ignore = IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
            patterns: vec![
                "target/".into(),
                "/.ryeos/node/remotes/".into(),
                ".env".into(),
            ],
        })
        .unwrap();
        let policy = no_project_snapshot_policy(&transfer_ignore).unwrap();

        assert_eq!(
            policy.node_patterns,
            vec![".env", "/.ryeos/node/remotes/", "target/"]
        );
        policy.validate().unwrap();
    }

    #[test]
    fn capture_live_is_bound_to_exact_pushed_snapshot() {
        let pushed = "11".repeat(32);
        let policy = pinned_policy(
            PinnedSource::CaptureLive {
                scope: ProjectCaptureScope::FullProject,
            },
            PinnedRealization::ReadOnly,
        );

        let bound = bind_destination_execution_policy(&policy, None, &pushed).unwrap();

        assert!(matches!(
            bound.project,
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::Snapshot { hash },
                ..
            } if hash == pushed
        ));
        assert!(matches!(
            policy.project,
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::CaptureLive { .. },
                ..
            }
        ));
    }

    #[test]
    fn current_head_is_bound_only_from_exact_local_admission() {
        let admitted = "22".repeat(32);
        let policy = pinned_policy(
            PinnedSource::CurrentHead {
                project: ryeos_state::project_identity::PushedProject::test_named("demo"),
            },
            PinnedRealization::ReadOnly,
        );

        let bound = bind_destination_execution_policy(&policy, Some(&admitted), &admitted).unwrap();

        assert!(matches!(
            bound.project,
            ProjectExecutionPolicy::Pinned {
                source: PinnedSource::Snapshot { hash },
                ..
            } if hash == admitted
        ));
        assert!(matches!(
            bind_destination_execution_policy(&policy, None, &admitted),
            Err(RemoteForwardError::ExecutionPolicyInvalid { .. })
        ));
    }

    #[test]
    fn declared_snapshot_must_match_local_admission() {
        let declared = "33".repeat(32);
        let admitted = "44".repeat(32);
        let policy = pinned_policy(
            PinnedSource::Snapshot {
                hash: declared.clone(),
            },
            PinnedRealization::ReadOnly,
        );

        assert!(matches!(
            bind_destination_execution_policy(&policy, Some(&admitted), &admitted),
            Err(RemoteForwardError::SnapshotAuthorityMismatch {
                authority: "execution-policy",
                expected,
                pushed,
            }) if expected == declared && pushed == admitted
        ));
    }

    #[test]
    fn pushed_snapshot_must_match_local_admission() {
        let admitted = "55".repeat(32);
        let pushed = "66".repeat(32);
        let policy = pinned_policy(
            PinnedSource::CurrentHead {
                project: ryeos_state::project_identity::PushedProject::test_named("demo"),
            },
            PinnedRealization::ReadOnly,
        );

        assert!(matches!(
            bind_destination_execution_policy(&policy, Some(&admitted), &pushed),
            Err(RemoteForwardError::SnapshotAuthorityMismatch {
                authority: "local-admission",
                expected,
                pushed: actual,
            }) if expected == admitted && actual == pushed
        ));
    }

    #[test]
    fn projectless_forwarding_stays_projectless() {
        let policy = ExecutionPolicy::projectless(ExecutionResponse::Wait);
        let pushed = "77".repeat(32);

        let bound = bind_destination_execution_policy(&policy, None, &pushed).unwrap();

        assert!(matches!(bound.project, ProjectExecutionPolicy::Projectless));
    }

    #[test]
    fn remote_advance_head_is_rejected_before_push() {
        let policy = pinned_policy(
            PinnedSource::CaptureLive {
                scope: ProjectCaptureScope::FullProject,
            },
            PinnedRealization::Cow {
                terminal_publication: TerminalPublication::AdvanceHead {
                    head_ref: "refs/projects/example".into(),
                    expected_hash: "88".repeat(32),
                },
            },
        );

        assert!(matches!(
            validate_forward_policy_authority(&policy, None),
            Err(RemoteForwardError::ExecutionPolicyInvalid { .. })
        ));
    }

    #[test]
    fn completed_remote_wait_execution_admits_publication_processing() {
        let response = serde_json::json!({
            "thread": {
                "thread_id": "T-completed",
                "status": "completed",
            },
            "result": {
                "outcome_code": "success",
            },
        });

        validate_remote_wait_completion(&response).unwrap();
    }

    #[test]
    fn failed_remote_wait_execution_retains_exact_terminal_outcome() {
        let response = serde_json::json!({
            "thread": {
                "thread_id": "T-failed",
                "status": "failed",
            },
            "result": {
                "outcome_code": "exit:1",
                "error": {"stderr": "boom"},
            },
        });

        let error = validate_remote_wait_completion(&response).unwrap_err();
        assert!(error.contains("T-failed"), "got: {error}");
        assert!(error.contains("status 'failed'"), "got: {error}");
        assert!(error.contains("outcome_code 'exit:1'"), "got: {error}");
    }

    #[test]
    fn nonterminal_or_malformed_remote_wait_evidence_fails_closed() {
        for response in [
            serde_json::json!({
                "thread": {"thread_id": "T-running", "status": "running"},
                "result": {},
            }),
            serde_json::json!({
                "thread": {"thread_id": "T-unknown", "status": "mystery"},
                "result": {},
            }),
            serde_json::json!({"result": {}}),
        ] {
            assert!(validate_remote_wait_completion(&response).is_err());
        }
    }
}
