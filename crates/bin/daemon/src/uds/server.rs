use std::sync::Arc;

use lillux::local_ipc::AuthenticatedUnixPeer;

use anyhow::{Context, Result, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};
#[cfg(test)]
use serde_json::Value;
use serde_json::json;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

#[cfg(test)]
use crate::uds::protocol::{RpcRequest, RpcResponse};
use ryeos_app::bundle_event_service::{
    BundleEventAppendParams, BundleEventMaterializeAttachmentParams, BundleEventReadChainParams,
    BundleEventScanParams, BundleEventService,
};
use ryeos_app::command_service::{CommandClaimParams, CommandCompleteParams, CommandSubmitParams};
use ryeos_app::event_store_service::{
    EventAppendBatchParams, EventAppendParams, EventReplayParams,
};
use ryeos_app::live_input_queue::MAX_LIVE_INPUT_POLL_RESPONSE_BYTES;
use ryeos_app::runtime_item_author_service::{RuntimeAuthorItemParams, RuntimeItemAuthorService};
use ryeos_app::runtime_project_snapshot_service::{
    RuntimeProjectSnapshotRequest, RuntimeProjectSnapshotService,
};
use ryeos_app::runtime_vault_service::{
    RuntimeVaultListParams, RuntimeVaultPutParams, RuntimeVaultRefParams, RuntimeVaultService,
};
use ryeos_app::state::AppState;
use ryeos_app::state_store::StateAnchorPublishParams;
use ryeos_app::thread_lifecycle::{
    ArtifactPublishParams, ThreadAttachProcessParams, ThreadContinuationParams, ThreadGetParams,
    ThreadMarkRunningParams,
};
use ryeos_runtime::callback_client::MAX_RUNTIME_REPLAY_PAGE_LIMIT;

mod accounting;
mod consumer_verification;
mod dedicated_sessions;
mod owner_label;
mod routing;
pub use routing::prime_own_executable_sha256;
#[cfg(feature = "crash-qualification-test-support")]
mod runtime_phase_cut;
mod scoped_child;
#[cfg(test)]
mod shutdown_refusal_tests;
mod transport;
mod workload_client;

#[cfg(test)]
pub(crate) use routing::dispatch;

struct DynamicServerInner {
    lifecycle: ArcSwap<ryeos_node::LifecycleResponse>,
    application: ArcSwapOption<ryeos_executor::SelectedApplicationPublication>,
    state_tasks: ryeos_app::app_state_tasks::AppStateTasks,
    /// The HTTP listener's own admission and router, through which
    /// `service.request` is served.
    signed_requests: std::sync::OnceLock<SignedRequestService>,
}

/// Serves one signed service request that arrived on the operator socket
/// through the HTTP listener's own admission and router. The daemon binary
/// supplies it at startup.
pub type SignedRequestService = std::sync::Arc<
    dyn Fn(
            axum::extract::Request,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = axum::response::Response> + Send>>
        + Send
        + Sync,
>;

/// Request-level UDS publication state. The listener can begin serving with
/// only lifecycle identity/progress, then publish AppState once callbacks are
/// safe. Each frame reloads this state, so a connection accepted during boot
/// observes later application and Ready publication.
#[derive(Clone)]
pub struct DynamicServerState {
    inner: Arc<DynamicServerInner>,
}

impl DynamicServerState {
    pub fn bootstrap(lifecycle: ryeos_node::LifecycleResponse) -> Result<Self> {
        lifecycle
            .validate()
            .map_err(|message| anyhow!("invalid initial lifecycle response: {message}"))?;
        Ok(Self {
            inner: Arc::new(DynamicServerInner {
                lifecycle: ArcSwap::from_pointee(lifecycle),
                application: ArcSwapOption::empty(),
                state_tasks: ryeos_app::app_state_tasks::AppStateTasks::default(),
                signed_requests: std::sync::OnceLock::new(),
            }),
        })
    }

    /// Serve `service.request` on the operator socket through `service`, the
    /// HTTP listener's own admission and router. Set once, at startup.
    pub fn serve_signed_requests_through(&self, service: SignedRequestService) {
        let _ = self.inner.signed_requests.set(service);
    }

    pub(crate) fn signed_requests(&self) -> Option<SignedRequestService> {
        self.inner.signed_requests.get().cloned()
    }

    pub fn publish_application(
        &self,
        publication: Arc<ryeos_executor::SelectedApplicationPublication>,
    ) {
        self.inner.application.store(Some(publication));
    }

    pub fn unpublish_application(&self) {
        self.inner.application.store(None);
    }

    pub fn publish_lifecycle(&self, lifecycle: ryeos_node::LifecycleResponse) -> Result<()> {
        lifecycle
            .validate()
            .map_err(|message| anyhow!("invalid lifecycle response: {message}"))?;
        let current = self.lifecycle();
        if lifecycle.identity != current.identity {
            anyhow::bail!("lifecycle identity cannot change after listener publication");
        }
        if current.status != ryeos_node::LifecycleWireState::Starting {
            anyhow::bail!("terminal lifecycle state cannot be republished");
        }
        if lifecycle.startup.sequence <= current.startup.sequence {
            anyhow::bail!("lifecycle publication sequence must increase");
        }
        if lifecycle.ready && self.inner.application.load().is_none() {
            anyhow::bail!("cannot publish Ready before application state");
        }
        self.inner.lifecycle.store(Arc::new(lifecycle));
        Ok(())
    }

    pub fn lifecycle(&self) -> Arc<ryeos_node::LifecycleResponse> {
        self.inner.lifecycle.load_full()
    }

    /// Close admission to the state-holding task tracker and wait for every
    /// admitted task (a UDS request owner, a launch) to finish. Shutdown calls
    /// this once, after the running-thread drain and before it closes the
    /// scheduler database and the live Store, because each such task holds a
    /// clone of the application state until it returns. Admission stays open
    /// through the drain on purpose: a runtime finishing during the drain still
    /// calls back (finalize, continuation) and that request, and any launch it
    /// starts, must be admitted; the join then covers them. Returns how many
    /// tasks were still running when `deadline` passed.
    pub async fn join_state_tasks(&self, deadline: std::time::Duration) -> usize {
        self.inner.state_tasks.close_and_join(deadline).await
    }

    /// The one tracker the application state carries; composition hands this
    /// same instance to `AppState::state_tasks`.
    pub fn state_tasks(&self) -> ryeos_app::app_state_tasks::AppStateTasks {
        self.inner.state_tasks.clone()
    }

    pub fn application_is_published(&self) -> bool {
        self.inner.application.load().is_some()
    }

    fn application(&self) -> Option<Arc<ryeos_executor::SelectedApplicationPublication>> {
        self.inner.application.load_full()
    }
}

pub async fn serve(
    listener: UnixListener,
    publication: Arc<ryeos_executor::SelectedApplicationPublication>,
) -> Result<()> {
    let app = publication.app().clone();
    let dynamic = DynamicServerState::bootstrap(ready_lifecycle_response(&app))?;
    dynamic.publish_application(publication);
    serve_dynamic(listener, dynamic).await
}

/// Which of the daemon's two Unix sockets accepted a connection. Both run the
/// same framing, peer and bearer authorization; they differ only in the
/// methods admitted before routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketSurface {
    /// The control socket: lifecycle and health reads for the CLI and local
    /// operators, plus every `runtime.*` callback.
    Operator,
    /// The callback-only socket handed to sandboxed tools and runtimes. It
    /// admits `runtime.*` alone, so a holder learns nothing the unauthenticated
    /// lifecycle and health reads would disclose about the node.
    RuntimeOnly,
}

impl SocketSurface {
    /// The gate applied to every request before routing.
    pub(crate) fn admits(self, method: &str) -> bool {
        match self {
            Self::Operator => true,
            Self::RuntimeOnly => method.starts_with("runtime."),
        }
    }
}

/// Serve the control socket and the callback-only socket from one task, so
/// losing either listener is a daemon listener loss.
pub async fn serve_dynamic_pair(
    operator: UnixListener,
    runtime_only: UnixListener,
    state: DynamicServerState,
) -> Result<()> {
    tokio::try_join!(
        serve_surface(operator, state.clone(), SocketSurface::Operator),
        serve_surface(runtime_only, state, SocketSurface::RuntimeOnly),
    )?;
    Ok(())
}

pub async fn serve_dynamic(listener: UnixListener, state: DynamicServerState) -> Result<()> {
    serve_surface(listener, state, SocketSurface::Operator).await
}

async fn serve_surface(
    listener: UnixListener,
    state: DynamicServerState,
    surface: SocketSurface,
) -> Result<()> {
    #[cfg(feature = "crash-qualification-test-support")]
    if surface == SocketSurface::Operator {
        runtime_phase_cut::initialize_from_env()?;
    }

    let mut connections = tokio::task::JoinSet::new();
    let connection_slots = Arc::new(Semaphore::new(MAX_UDS_CONNECTIONS));
    let frame_bytes = Arc::new(Semaphore::new(MAX_UDS_IN_FLIGHT_FRAME_BYTES));
    let mut shutdown_rx = crate::subscribe_shutdown();
    let shutdown = async move {
        // Subscribe before checking the flag so a request racing listener startup
        // is observed either through the durable process-local flag or the channel.
        if crate::shutdown_requested() {
            return;
        }
        match shutdown_rx.as_mut() {
            Some(receiver) => {
                let _ = receiver.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(shutdown);

    let listener_result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            permit = Arc::clone(&connection_slots).acquire_owned() => {
                let connection_permit = permit.context("UDS connection semaphore closed")?;
                let accepted = tokio::select! {
                    biased;
                    _ = &mut shutdown => break Ok(()),
                    accepted = listener.accept() => accepted,
                };
                let (stream, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => break Err(error).context("uds accept failed"),
                };
                let state = state.clone();
                let frame_bytes = Arc::clone(&frame_bytes);
                connections.spawn(async move {
                    let _connection_permit = connection_permit;
                    let result =
                        transport::handle_connection(stream, state, frame_bytes, surface).await;
                    drop(_connection_permit);
                    result
                });
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(joined) = joined {
                    report_connection_exit(joined);
                }
            }
        }
    };

    // No connection may outlive the supervised UDS listener. In particular,
    // shutdown must cancel frames already blocked in reads or runtime dispatch.
    connections.abort_all();
    loop {
        let joined = connections.join_next().await;
        let Some(joined) = joined else {
            break;
        };
        report_connection_exit(joined);
    }

    listener_result
}

fn report_connection_exit(joined: std::result::Result<Result<()>, tokio::task::JoinError>) {
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, "uds connection error"),
        Err(error) if error.is_cancelled() => {}
        Err(error) => tracing::error!(%error, "uds connection task failed"),
    }
}

fn ready_lifecycle_response(state: &AppState) -> ryeos_node::LifecycleResponse {
    let ready_at = lillux::time::iso8601_now();
    let build = &state.daemon_build;
    let identity = ryeos_node::LifecycleIdentity {
        pid: std::process::id(),
        bind: state.config.bind.to_string(),
        uds_path: state.config.uds_path.clone(),
        app_root: state.config.app_root.clone(),
        started_at: state.started_at_iso.clone(),
        version: build.version.to_string(),
        revision: Some(build.revision.to_string()),
        build_date: Some(build.build_date.to_string()),
    };
    let mut startup = ryeos_node::StartupSnapshot::bootstrapping(&state.started_at_iso);
    startup.phase_started_at = ready_at.clone();
    startup.elapsed_ms = state.started_at.elapsed().as_millis() as u64;
    let mut response = ryeos_node::LifecycleResponse::running(identity, ready_at, startup);
    response.thread_projection =
        serde_json::to_value(state.state_store.projection_health_snapshot()).ok();
    response
}

const MAX_UDS_CONNECTIONS: usize = 32;
const MAX_UDS_IN_FLIGHT_FRAME_BYTES: usize = 32 * 1024 * 1024;

const TRANSPORT_FIELDS: &[&str] = &["callback_token", "thread_auth_token"];

fn strip_transport_fields(params: &serde_json::Value) -> serde_json::Value {
    match params {
        serde_json::Value::Object(map) => {
            let filtered: serde_json::Map<String, serde_json::Value> = map
                .iter()
                .filter(|(k, _)| !TRANSPORT_FIELDS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            serde_json::Value::Object(filtered)
        }
        other => other.clone(),
    }
}

pub(crate) async fn dispatch_runtime_method(
    method: &str,
    params: &serde_json::Value,
    state: &AppState,
    peer: Option<&AuthenticatedUnixPeer>,
) -> Result<serde_json::Value> {
    dispatch_runtime_method_with_publication(method, params, state, peer, None).await
}

pub(crate) async fn dispatch_runtime_method_with_publication(
    method: &str,
    params: &serde_json::Value,
    state: &AppState,
    peer: Option<&AuthenticatedUnixPeer>,
    publication: Option<&ryeos_executor::SelectedApplicationPublication>,
) -> Result<serde_json::Value> {
    // Validate the callback token on ALL runtime.* methods, by access class:
    //
    //  - thread-auth methods (dispatch_action, spawn_follow_child) prove a
    //    per-request `thread_auth_token` against the caller's own thread here,
    //    then do their own stronger validation (callback token + exact thread +
    //    server-side trust derivation) in the handler.
    //  - chain *reads* (get_thread / replay) may target any thread in the
    //    capability's own chain — a successor rehydrates by folding its
    //    predecessors. Authorized by state-checked chain membership, never an
    //    exact-thread match.
    //  - everything else (writes + lifecycle: append, finalize, mark_running,
    //    request_continuation, publish_artifact, vault/bundle writes) requires an
    //    exact-thread match. A chain read must never widen into a chain write.
    let mut validated_thread_auth: Option<ryeos_app::callback_token::ThreadAuthState> = None;
    let callback_cap = if is_thread_auth_method(method) {
        // Per-request identity proof against the caller's own thread. Missing or
        // invalid = hard fail, no fallback. The handler re-validates the callback
        // token and derives principal / provenance / caps from server-side state.
        let tat = params
            .get("thread_auth_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing thread_auth_token on {method}"))?;
        let thread_id = params
            .get("thread_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing thread_id on {method}"))?;
        state.thread_auth.validate(tat, thread_id)?;
        let token = params
            .get("callback_token")
            .and_then(|value| value.as_str())
            .ok_or_else(|| anyhow!("missing callback_token on {method}"))?;
        // The handler repeats the stronger operation-specific validation. Keep
        // the exact callback capability here as well so shared execution-tree
        // deadline admission cannot be bypassed by the two-proof action path.
        Some(
            state
                .callback_tokens
                .validate_token_and_thread(token, thread_id)?,
        )
    } else if matches!(
        method,
        "runtime.poll_input"
            | "runtime.consumer_verification_inputs"
            | "runtime.consumer_verification_observe"
            | "runtime.consumer_verification_settle"
            | "runtime.consumer_verification_start"
            | "runtime.author_item"
            | "runtime.request_input"
            | "runtime.project_snapshot"
            | "runtime.provider_attempt_prepare"
            | "runtime.provider_attempt_mark_issued"
            | "runtime.provider_attempt_settle"
            | "runtime.provider_attempt_release_unissued"
            | "runtime.provider_attempt_local_stream_start"
            | "runtime.provider_attempt_local_stream_next"
            | "runtime.provider_attempt_local_stream_control"
            | "runtime.scoped_child_expected_source"
            | "runtime.scoped_child_expected_isolation_class"
            | "runtime.scoped_child_start"
            | "runtime.scoped_child_resume"
            | "runtime.scoped_child_observe"
            | "runtime.scoped_child_abort"
            | "runtime.scoped_child_write"
            | "runtime.scoped_child_read"
            | "runtime.scoped_child_close_input"
    ) {
        // runtime.poll_input drains staged operator inputs and persists them as
        // durable `cognition_in` for the running thread. Require BOTH proofs the
        // runtime holds: the per-request thread_auth_token (like dispatch_action)
        // AND the exact-thread callback token (write tier — it appends durable
        // events). runtime.author_item and runtime.project_snapshot may also
        // perform durable project writes, so they use the same two-proof
        // boundary. Either proof alone is insufficient.
        let tat = params
            .get("thread_auth_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing thread_auth_token on {method}"))?;
        let thread_id = params
            .get("thread_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing thread_id"))?;
        let thread_auth = state.thread_auth.validate(tat, thread_id)?;
        if matches!(
            method,
            "runtime.author_item"
                | "runtime.project_snapshot"
                | "runtime.provider_attempt_prepare"
                | "runtime.provider_attempt_mark_issued"
                | "runtime.provider_attempt_local_stream_start"
        ) {
            validated_thread_auth = Some(thread_auth);
        }
        let token = params
            .get("callback_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing callback_token"))?;
        Some(
            state
                .callback_tokens
                .validate_token_and_thread(token, thread_id)?,
        )
    } else if method == "runtime.get_delegate" {
        // The caller is the thread the token was minted for. The child it asks
        // about is authorized by the daemon's own record of who started it, in
        // the handler, never by anything the request asserts.
        let token = params
            .get("callback_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing callback_token"))?;
        Some(state.callback_tokens.validate_token_only(token)?)
    } else if is_chain_read_method(method) {
        let token = params
            .get("callback_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing callback_token"))?;
        let cap = state.callback_tokens.validate_token_only(token)?;
        authorize_chain_read(&cap, params, state)?;
        Some(cap)
    } else {
        let token = params
            .get("callback_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing callback_token"))?;
        let thread_id = params
            .get("thread_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing thread_id"))?;
        Some(
            state
                .callback_tokens
                .validate_token_and_thread(token, thread_id)?,
        )
    };

    let callback_launch_owner = callback_cap
        .as_ref()
        .map(|cap| {
            cap.launch_owner
                .as_deref()
                .ok_or_else(|| anyhow!("execution callback capability has no launch owner"))
        })
        .transpose()?;
    if let (Some(cap), Some(owner)) = (callback_cap.as_ref(), callback_launch_owner) {
        state
            .state_store
            .assert_launch_owner(&cap.thread_id, owner)?;
    }

    if let Some(cap) = callback_cap.as_ref() {
        cap.runtime_method_surface.permits_runtime_method(method)?;
        // A thread under a workload ceiling reaches only the callback methods
        // classified as judged or bookkeeping; every other method, including
        // one added later, is refused before its body runs.
        ryeos_app::callback_token::authorize_runtime_method_under_thread_ceiling(
            &cap.thread_ceiling,
            method,
        )
        .map_err(|refusal| {
            anyhow::Error::new(
                ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                    code: refusal.code.to_owned(),
                    message: refusal.message,
                    binding: None,
                },
            )
        })?;
        // A method that judges the thread's minted capabilities is judged
        // first against its owner's live grant, so a grant narrowed or
        // withdrawn since launch stops the run at its next act.
        if ryeos_app::run_live_authority::is_owner_judged_runtime_method(method) {
            ryeos_app::run_live_authority::judge_running_act(state, cap).map_err(|refusal| {
                match refusal {
                    ryeos_app::launch_authority::LaunchRefusal::Refused { code, message } => {
                        anyhow::Error::new(
                            ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                                code: code.to_owned(),
                                message: format!("callback `{method}` refused: {message}"),
                                binding: None,
                            },
                        )
                    }
                    ryeos_app::launch_authority::LaunchRefusal::Unavailable(reason) => {
                        anyhow!("launch authority unavailable: {reason}")
                    }
                }
            })?;
        }
        if matches!(
            method,
            "runtime.consumer_verification_inputs"
                | "runtime.consumer_verification_observe"
                | "runtime.consumer_verification_settle"
                | "runtime.consumer_verification_start"
        ) && cap.remote_consumer_grant.is_none()
        {
            return Err(anyhow!(
                "consumer verification inputs require an admitted remote grant"
            ));
        }
        // The ordinary managed-runtime method surface is deliberately broad.
        // It must never itself confer authority to start or observe a
        // qualification producer: only the root's protected launch grant can.
        if matches!(
            method,
            "runtime.scoped_child_expected_source"
                | "runtime.scoped_child_expected_isolation_class"
                | "runtime.scoped_child_start"
                | "runtime.scoped_child_resume"
                | "runtime.scoped_child_observe"
                | "runtime.scoped_child_abort"
                | "runtime.scoped_child_write"
                | "runtime.scoped_child_read"
                | "runtime.scoped_child_close_input"
        ) && cap.scoped_producer_grant.is_none()
        {
            return Err(anyhow!(
                "scoped child method requires an admitted producer grant"
            ));
        }
    }
    enforce_aggregate_work_deadline(method, state, callback_cap.as_ref())?;

    enforce_runtime_callback_admission(method, params, state)?;

    // Retain both original bearer strings in a confidential, move-only owner
    // before stripping them from the typed service payload. This owner is not
    // proof of selected admission; dedicated-session start performs the
    // paired Store issuer only after its actual financial owner is prepared.
    let dedicated_credentials = if method == "runtime.start_dedicated_session" {
        let callback = params
            .get("callback_token")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("dedicated-session start requires callback_token"))?;
        let thread_auth = params
            .get("thread_auth_token")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("dedicated-session start requires thread_auth_token"))?;
        Some(
            ryeos_app::DedicatedWorkerCredentialTransport::from_transport(
                callback.to_owned(),
                thread_auth.to_owned(),
            )?,
        )
    } else {
        None
    };

    // Strip transport-level fields before typed deserialization so
    // deny_unknown_fields on the RPC param structs doesn't reject
    // callback_token.
    let clean_params = strip_transport_fields(params);

    match method {
        ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD => {
            // Launch preparation retains a large future. Keep it out of the
            // inline dispatcher used by every callback, including small reads.
            Box::pin(ryeos_executor::execution::runtime_dispatch::handle(
                params, state,
            ))
            .await
        }
        "runtime.spawn_follow_child" => {
            Box::pin(ryeos_executor::execution::spawn_follow_child::handle(
                params, state,
            ))
            .await
        }
        "runtime.append_event" => handle_append_event(&clean_params, state, callback_cap.as_ref()),
        "runtime.append_events" => {
            handle_append_event_batch(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.replay_events" => handle_replay_events(&clean_params, state),
        "runtime.read_attachment" => {
            handle_read_attachment(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.bundle_events_append" => {
            handle_bundle_events_append(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.bundle_events_read_chain" => {
            handle_bundle_events_read_chain(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.bundle_events_scan" => {
            handle_bundle_events_scan(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.bundle_events_materialize_attachment" => {
            handle_bundle_events_materialize_attachment(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.vault_put" => {
            handle_runtime_vault_put(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.vault_get" => {
            handle_runtime_vault_get(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.vault_delete" => {
            handle_runtime_vault_delete(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.vault_list" => {
            handle_runtime_vault_list(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.request_input" => {
            handle_runtime_request_input(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.author_item" => handle_runtime_author_item(
            &clean_params,
            state,
            callback_cap.as_ref(),
            validated_thread_auth.as_ref(),
        ),
        "runtime.project_snapshot" => handle_runtime_project_snapshot(
            &clean_params,
            state,
            callback_cap.as_ref(),
            validated_thread_auth.as_ref(),
        ),
        "runtime.start_dedicated_session" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("dedicated-session start requires callback authority"))?;
            dedicated_sessions::start(
                &clean_params,
                state,
                cap,
                publication,
                dedicated_credentials,
            )
            .await
        }
        "runtime.dedicated_session_status" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("dedicated-session status requires callback authority"))?;
            dedicated_sessions::status(&clean_params, state, cap)
        }
        "runtime.wait_dedicated_session" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("dedicated-session wait requires callback authority"))?;
            dedicated_sessions::wait(&clean_params, state, cap).await
        }
        "runtime.dedicated_session_command" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("dedicated-session command requires callback authority"))?;
            dedicated_sessions::command(&clean_params, state, cap).await
        }
        "runtime.dedicated_session_command_observation" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("dedicated-session command observation requires callback authority")
            })?;
            dedicated_sessions::command_observation(&clean_params, state, cap)
        }
        "runtime.terminate_dedicated_session" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("dedicated-session termination requires callback authority")
            })?;
            dedicated_sessions::terminate(&clean_params, state, cap).await
        }
        "runtime.finalize_thread" => {
            let owner = callback_launch_owner
                .ok_or_else(|| anyhow!("runtime.finalize_thread requires a launch owner"))?;
            let capability = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("runtime.finalize_thread requires callback capability authority")
            })?;
            let result = handle_finalize(&clean_params, state, owner, capability).await?;
            // A self-finalizing follow child (the normal path) flips its waiter to
            // `ready` here — kick the parent resume live, keyed on the child's chain.
            if let Some(chain_root_id) = result.get("chain_root_id").and_then(|v| v.as_str()) {
                ryeos_executor::execution::launch::kick_launch_window_for_terminal(
                    state,
                    chain_root_id,
                );
                ryeos_executor::execution::launch::kick_follow_resume_if_ready(
                    state,
                    chain_root_id,
                );
            }
            Ok(result)
        }
        "runtime.mark_running" => handle_mark_running(&clean_params, state),
        "runtime.request_continuation" => {
            let (result, prepared) =
                Box::pin(handle_request_continuation(&clean_params, state)).await?;
            match prepared {
                Some(prepared) if !continuation_is_parked(state, &clean_params, &result) => {
                    spawn_machine_continuation_launch(state, &result, prepared);
                }
                Some(prepared) => drop(prepared),
                None => {
                    // A parked run's successor, recorded unprepared: the wait
                    // must move to it so only the resume sweep launches it.
                    continuation_is_parked(state, &clean_params, &result);
                }
            }
            Ok(result)
        }
        "runtime.publish_artifact" => handle_publish_artifact(&clean_params, state),
        "runtime.publish_state_anchor" => handle_publish_state_anchor(&clean_params, state),
        "runtime.publish_project_observation" => {
            handle_publish_project_observation(&clean_params, state, callback_cap.as_ref())
        }
        "runtime.get_facets" => handle_get_facets(&clean_params, state),
        "runtime.get_thread" => handle_get(&clean_params, state),
        "runtime.get_delegate" => handle_get_delegate(&clean_params, state, callback_cap.as_ref()),
        "runtime.submit_command" => {
            handle_submit_command(&clean_params, state, callback_cap.as_ref()).await
        }
        "runtime.claim_commands" => handle_claim_commands(&clean_params, state),
        "runtime.complete_command" => handle_complete_command(&clean_params, state),
        "runtime.get_thread_events" => handle_replay_events(&clean_params, state),
        "runtime.attach_process" => {
            let owner = callback_launch_owner
                .ok_or_else(|| anyhow!("runtime.attach_process requires a launch owner"))?;
            handle_attach_process(&clean_params, state, peer, owner).await
        }
        "runtime.poll_input" => handle_poll_input(&clean_params, state),
        "runtime.provider_attempt_prepare" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_prepare requires a callback capability")
            })?;
            let owner = callback_launch_owner
                .ok_or_else(|| anyhow!("provider_attempt_prepare requires a launch owner"))?;
            let thread_auth = validated_thread_auth.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_prepare requires validated thread authority")
            })?;
            accounting::handle_provider_attempt_prepare(
                &clean_params,
                state,
                cap,
                owner,
                thread_auth,
            )
        }
        "runtime.provider_attempt_mark_issued" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_mark_issued requires a callback capability")
            })?;
            let owner = callback_launch_owner
                .ok_or_else(|| anyhow!("provider_attempt_mark_issued requires a launch owner"))?;
            let thread_auth = validated_thread_auth.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_mark_issued requires validated thread authority")
            })?;
            accounting::handle_provider_attempt_mark_issued(
                &clean_params,
                state,
                cap,
                owner,
                thread_auth,
            )
        }
        "runtime.provider_attempt_settle" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("provider_attempt_settle requires a callback capability"))?;
            let owner = callback_launch_owner
                .ok_or_else(|| anyhow!("provider_attempt_settle requires a launch owner"))?;
            let outcome =
                accounting::handle_provider_attempt_settle(&clean_params, state, cap, owner);
            if let Err(error) = &outcome {
                accounting::log_settle_refusal(&cap.thread_id, &clean_params, error);
            }
            outcome
        }
        "runtime.provider_attempt_release_unissued" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_release_unissued requires a callback capability")
            })?;
            let owner = callback_launch_owner.ok_or_else(|| {
                anyhow!("provider_attempt_release_unissued requires a launch owner")
            })?;
            accounting::handle_provider_attempt_release_unissued(&clean_params, state, cap, owner)
        }
        "runtime.provider_attempt_get" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("provider_attempt_get requires a callback capability"))?;
            accounting::handle_provider_attempt_get(&clean_params, state, cap)
        }
        "runtime.provider_attempt_local_stream_start" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_local_stream_start requires a callback capability")
            })?;
            validated_thread_auth.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_local_stream_start requires validated thread authority")
            })?;
            // Derive only from the actual two-proof callback stores. Preserve
            // this opaque owner across the asynchronous pooled-start closure;
            // accounting scope JSON alone cannot supply its original clock.
            let original_budget =
                ryeos_app::handler_context::HandlerContext::budget_from_verified_callback(
                    state,
                    params
                        .get("callback_token")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| {
                            anyhow!("local stream original budget lacks callback token")
                        })?,
                    params
                        .get("thread_auth_token")
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| {
                            anyhow!("local stream original budget lacks thread auth token")
                        })?,
                    &cap.thread_id,
                )?;
            accounting::handle_provider_attempt_local_stream_start(
                &clean_params,
                state,
                cap,
                original_budget,
            )
        }
        "runtime.provider_attempt_local_stream_next" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_local_stream_next requires a callback capability")
            })?;
            accounting::handle_provider_attempt_local_stream_next(&clean_params, state, cap).await
        }
        "runtime.provider_attempt_local_stream_control" => {
            let cap = callback_cap.as_ref().ok_or_else(|| {
                anyhow!("provider_attempt_local_stream_control requires a callback capability")
            })?;
            accounting::handle_provider_attempt_local_stream_control(&clean_params, state, cap)
        }
        "runtime.consumer_verification_inputs" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("consumer inputs require callback authority"))?;
            consumer_verification::inputs(&clean_params, state, cap).await
        }
        "runtime.consumer_verification_observe" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("consumer observation requires callback authority"))?;
            consumer_verification::observe(&clean_params, state, cap).await
        }
        "runtime.consumer_verification_settle" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("consumer settlement requires callback authority"))?;
            consumer_verification::settle(&clean_params, state, cap).await
        }
        "runtime.consumer_verification_start" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("consumer start requires callback authority"))?;
            consumer_verification::start(&clean_params, state, cap).await
        }
        "runtime.scoped_child_expected_source"
        | "runtime.scoped_child_expected_isolation_class"
        | "runtime.scoped_child_start"
        | "runtime.scoped_child_resume"
        | "runtime.scoped_child_observe"
        | "runtime.scoped_child_abort"
        | "runtime.scoped_child_write"
        | "runtime.scoped_child_read"
        | "runtime.scoped_child_close_input" => {
            let cap = callback_cap
                .as_ref()
                .ok_or_else(|| anyhow!("scoped child operation requires callback authority"))?;
            scoped_child::handle(method, &clean_params, state, cap).await
        }
        #[cfg(feature = "crash-qualification-test-support")]
        "runtime.test_phase_cut" => runtime_phase_cut::reach(&clean_params).await,
        other => anyhow::bail!("unknown runtime method: {other}"),
    }
}

fn enforce_aggregate_work_deadline(
    method: &str,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<()> {
    enforce_aggregate_work_deadline_at_ms(method, state, cap, lillux::time::timestamp_millis())
}

fn enforce_aggregate_work_deadline_at_ms(
    method: &str,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
    now_ms: i64,
) -> Result<()> {
    // Gate every callback that can begin/advance child work, provider work, or
    // durable workload publication. Reads and lifecycle/accounting settlement
    // remain available after expiry so the daemon can fail and clean up the
    // already-admitted tree without stranding authority.
    if !matches!(
        method,
        "runtime.dispatch_action"
            | "runtime.spawn_follow_child"
            | "runtime.request_input"
            | "runtime.append_event"
            | "runtime.append_events"
            | "runtime.bundle_events_append"
            | "runtime.bundle_events_materialize_attachment"
            | "runtime.vault_put"
            | "runtime.author_item"
            | "runtime.project_snapshot"
            | "runtime.request_continuation"
            | "runtime.publish_artifact"
            | "runtime.publish_state_anchor"
            | "runtime.publish_project_observation"
            | "runtime.submit_command"
            | "runtime.claim_commands"
            | "runtime.poll_input"
            | "runtime.provider_attempt_prepare"
            | "runtime.provider_attempt_mark_issued"
            | "runtime.provider_attempt_local_stream_start"
            | "runtime.provider_attempt_local_stream_next"
            | "runtime.scoped_child_expected_source"
            | "runtime.scoped_child_expected_isolation_class"
            | "runtime.scoped_child_start"
            | "runtime.scoped_child_write"
            | "runtime.scoped_child_close_input"
            | "runtime.consumer_verification_inputs"
            | "runtime.consumer_verification_observe"
            | "runtime.consumer_verification_start"
    ) {
        return Ok(());
    }
    enforce_aggregate_deadline(state, cap, now_ms)
}

fn enforce_aggregate_deadline(
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
    now_ms: i64,
) -> Result<()> {
    let Some(scope) = cap.and_then(|cap| cap.accounting_scope.as_ref()) else {
        return Ok(());
    };
    let accounting = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow!("sealed accounting scope has no live accounting ledger"))?;
    let budget = accounting
        .execution_resource_budget_snapshot(&scope.execution_budget_id)?
        .ok_or_else(|| anyhow!("sealed execution scope has no aggregate budget authority"))?;
    if budget
        .deadline_at_ms
        .is_some_and(|deadline| now_ms >= deadline)
    {
        return Err(
            ryeos_executor::dispatch_error::DispatchError::LaunchPreparationFailed {
                code: "budget_exhausted".to_owned(),
                message: "aggregate execution duration elapsed".to_owned(),
                classification: "policy".to_owned(),
                binding: None,
                details: Box::new(std::collections::BTreeMap::new()),
            }
            .into(),
        );
    }
    Ok(())
}

/// Fence callback mutations once a durable stop (or daemon shutdown) has
/// closed authoring. Cooperative cancellation retains only the narrow surface
/// needed to settle already-issued commands and finalize.
fn enforce_runtime_callback_admission(
    method: &str,
    params: &serde_json::Value,
    state: &AppState,
) -> Result<()> {
    if is_unrestricted_runtime_read_method(method) || method == "runtime.attach_process" {
        return Ok(());
    }
    let thread_id = params
        .get("thread_id")
        .and_then(|value| value.as_str())
        .ok_or_else(|| anyhow!("missing thread_id on {method}"))?;

    if is_running_runtime_mutation(method) || is_sensitive_runtime_read_method(method) {
        let admitted = state
            .state_store
            .ensure_running_runtime_mutation_allowed(thread_id);
        // A stopped runtime may still say it saw the stop and return the
        // results of tool calls it had started. Such an append is let through
        // to the event store, which admits only those records, each bounded,
        // and only inside the stop's window. It passes only when the append is
        // made entirely of those two record types, the stop window is open
        // (fenced, not terminated) and the callback token is the thread's own;
        // anything else keeps the refusal.
        if admitted.is_err()
            && appends_only_stop_window_records(method, params)
            && callback_token_is_the_threads_own(state, params, thread_id)
            && state.state_store.stop_window_is_open(thread_id)?
        {
            return Ok(());
        }
        return admitted;
    }
    state
        .state_store
        .ensure_runtime_callback_mutation_allowed(thread_id, is_stop_completion_method(method))
}

/// Whether the request's callback token is live and was minted for
/// `thread_id` itself.
fn callback_token_is_the_threads_own(
    state: &AppState,
    params: &serde_json::Value,
    thread_id: &str,
) -> bool {
    params
        .get("callback_token")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|token| {
            state
                .callback_tokens
                .validate_token_and_thread(token, thread_id)
                .is_ok()
        })
}

/// Whether an append names only the record types a stopped runtime may still
/// append: `thread_stop_observed` and `tool_call_result`.
fn appends_only_stop_window_records(method: &str, params: &serde_json::Value) -> bool {
    let exempt = |event: &serde_json::Value| {
        matches!(
            event.get("event_type").and_then(serde_json::Value::as_str),
            Some(
                ryeos_state::event_types::THREAD_STOP_OBSERVED
                    | ryeos_state::event_types::TOOL_CALL_RESULT
            )
        )
    };
    match method {
        "runtime.append_event" => params.get("event").is_some_and(exempt),
        "runtime.append_events" => params
            .get("events")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|events| !events.is_empty() && events.iter().all(exempt)),
        _ => false,
    }
}

fn is_running_runtime_mutation(method: &str) -> bool {
    #[cfg(feature = "crash-qualification-test-support")]
    if method == "runtime.test_phase_cut" {
        return true;
    }
    matches!(
        method,
        "runtime.append_event"
            | "runtime.append_events"
            | ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD
            | "runtime.spawn_follow_child"
            | "runtime.request_continuation"
            | "runtime.request_input"
            | "runtime.author_item"
            | "runtime.project_snapshot"
            | "runtime.start_dedicated_session"
            | "runtime.dedicated_session_command"
            | "runtime.terminate_dedicated_session"
            | "runtime.vault_put"
            | "runtime.vault_delete"
            | "runtime.bundle_events_append"
            | "runtime.bundle_events_materialize_attachment"
            | "runtime.publish_artifact"
            | "runtime.publish_state_anchor"
            | "runtime.publish_project_observation"
            | "runtime.submit_command"
            | "runtime.poll_input"
            | "runtime.provider_attempt_prepare"
            | "runtime.provider_attempt_mark_issued"
            | "runtime.provider_attempt_local_stream_start"
            | "runtime.scoped_child_start"
            | "runtime.consumer_verification_settle"
            | "runtime.consumer_verification_start"
            | "runtime.scoped_child_write"
            | "runtime.scoped_child_close_input"
    )
}

fn is_stop_completion_method(method: &str) -> bool {
    matches!(
        method,
        "runtime.finalize_thread"
            | "runtime.claim_commands"
            | "runtime.complete_command"
            | "runtime.provider_attempt_settle"
            | "runtime.provider_attempt_release_unissued"
            | "runtime.provider_attempt_local_stream_control"
            | "runtime.scoped_child_resume"
            | "runtime.scoped_child_observe"
            | "runtime.scoped_child_abort"
    )
}

fn is_unrestricted_runtime_read_method(method: &str) -> bool {
    is_chain_read_method(method)
        || method == "runtime.get_delegate"
        || method == "runtime.get_facets"
        || method == "runtime.provider_attempt_get"
}

/// Reads that expose bundle state or vault material are live authority, not
/// post-run inspection. Stop/shutdown/terminal therefore revoke them at the
/// same running-thread boundary as authoring.
fn is_sensitive_runtime_read_method(method: &str) -> bool {
    matches!(
        method,
        "runtime.bundle_events_read_chain"
            | "runtime.bundle_events_scan"
            | "runtime.vault_get"
            | "runtime.vault_list"
            | "runtime.provider_attempt_local_stream_next"
            | "runtime.dedicated_session_status"
            | "runtime.wait_dedicated_session"
            | "runtime.dedicated_session_command_observation"
            | "runtime.scoped_child_expected_source"
            | "runtime.scoped_child_expected_isolation_class"
            | "runtime.scoped_child_read"
            | "runtime.consumer_verification_inputs"
            | "runtime.consumer_verification_observe"
    )
}

/// Runtime methods that carry a per-request `thread_auth_token`. The prelude
/// proves the token against the caller's own `thread_id`; the handler performs
/// the stronger validation (callback token + exact thread) and derives every
/// trust-bearing field (principal, provenance, caps) from server-side state.
fn is_thread_auth_method(method: &str) -> bool {
    matches!(
        method,
        ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD | "runtime.spawn_follow_child"
    )
}

/// Runtime read methods a callback may invoke against any thread in its own
/// chain (to rehydrate predecessors), not just its exact thread. Reads only.
fn is_chain_read_method(method: &str) -> bool {
    matches!(
        method,
        "runtime.get_thread"
            | "runtime.replay_events"
            | "runtime.get_thread_events"
            | "runtime.read_attachment"
    )
}

/// Authorize a chain read: the capability's own thread and the read target must
/// share a chain root. Reads across a chain (predecessors/siblings) are allowed;
/// reads into another chain are rejected. Membership is resolved from state —
/// the runtime cannot assert its own chain.
fn authorize_chain_read(
    cap: &ryeos_app::callback_token::CallbackCapability,
    params: &serde_json::Value,
    state: &AppState,
) -> Result<()> {
    let cap_chain = state
        .state_store
        .get_thread(&cap.thread_id)?
        .map(|d| d.chain_root_id)
        .ok_or_else(|| anyhow!("callback capability thread not found: {}", cap.thread_id))?;

    // Target chain: an explicit `chain_root_id` param wins; otherwise the
    // requested `thread_id`'s chain root.
    let target_chain = if let Some(cr) = params.get("chain_root_id").and_then(|v| v.as_str()) {
        cr.to_string()
    } else {
        let thread_id = params
            .get("thread_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("chain read requires thread_id or chain_root_id"))?;
        state
            .state_store
            .get_thread(thread_id)?
            .map(|d| d.chain_root_id)
            .ok_or_else(|| anyhow!("chain read target thread not found: {thread_id}"))?
    };

    if cap_chain != target_chain {
        anyhow::bail!("callback capability does not authorize reads outside its chain");
    }
    Ok(())
}

fn handle_mark_running(params: &serde_json::Value, state: &AppState) -> Result<serde_json::Value> {
    let params: ThreadMarkRunningParams =
        serde_json::from_value(params.clone()).context("invalid runtime.mark_running params")?;
    serde_json::to_value(state.threads.mark_running(&params.thread_id)?)
        .context("failed to encode runtime.mark_running result")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeAttachProcessParams {
    thread_id: String,
}

async fn handle_attach_process(
    params: &serde_json::Value,
    state: &AppState,
    peer: Option<&AuthenticatedUnixPeer>,
    launch_owner: &str,
) -> Result<serde_json::Value> {
    let wire: RuntimeAttachProcessParams =
        serde_json::from_value(params.clone()).context("invalid runtime.attach_process params")?;
    let peer = require_attaching_peer(peer)?;
    // Peer PID is in the daemon's namespace; runtime-local PID 1 is not the
    // host PID. The exact callback launch owner and existing immutable process
    // attachment remain authoritative. Do not add a namespace translation,
    // claimed PID, or runtime/kind-specific exception here.
    let process_identity = ryeos_app::process::execution_process_identity_from_lillux(
        peer.exact_process_identity(None)
            .context("capture runtime process identity from authenticated Unix peer")?,
        None,
    )?;
    let params = ThreadAttachProcessParams {
        thread_id: wire.thread_id,
        pid: peer.pid(),
        pgid: process_identity.pgid(),
        process_identity: Some(process_identity),
        metadata: None,
        // A self-attach carries no launch facts; the row's admitted metadata
        // stays authoritative, and this placeholder names the node's current
        // generation only because every metadata value names one.
        launch_metadata: ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted(format!(
            "sha256:{}",
            state.node_policy.generation_digest()
        )),
    };
    let attached = match state.threads.attach_process_owned(&params, launch_owner) {
        Ok(thread) => thread,
        Err(error) => {
            if let Some(identity) = params.process_identity.clone()
                && let Err(join_error) = tokio::task::spawn_blocking(move || {
                    ryeos_app::process::kill_by_action(
                        &identity,
                        ryeos_app::process::ShutdownAction::Hard,
                    )
                })
                .await
            {
                tracing::warn!(
                    thread_id = %params.thread_id,
                    error = %join_error,
                    "runtime.attach_process cleanup worker failed"
                );
            }
            return Err(error)
                .context("runtime.attach_process refused; spawned process-group kill attempted");
        }
    };
    if state
        .state_store
        .launch_window_is_cancelled(&attached.chain_root_id)?
    {
        let stop_state = state.clone();
        let stop_thread_id = attached.thread_id.clone();
        // The launch window was cancelled before this attach: the node carries
        // that cancellation to the late process.
        let request = ryeos_app::state_store::StopRequest::new(
            ryeos_app::state_store::StopIntent::Cancel,
            ryeos_app::state_store::StopRequestOrigin::NodeAction,
            ryeos_app::state_store::StopRequester::Node(state.identity.principal_id()),
        );
        let report = tokio::task::spawn_blocking(move || {
            ryeos_app::cascade::signal_thread(
                &stop_state,
                &stop_thread_id,
                ryeos_app::cascade::CascadeMode::Graceful,
                &request,
            )
        })
        .await
        .context("late attachment cancellation worker failed")?;
        tracing::info!(
            thread_id = %attached.thread_id,
            report = %report,
            "late follow-child process attachment observed cancellation tombstone"
        );
    }
    serde_json::to_value(attached).context("failed to encode runtime.attach_process result")
}

fn require_attaching_peer(peer: Option<&AuthenticatedUnixPeer>) -> Result<&AuthenticatedUnixPeer> {
    peer.ok_or_else(|| {
        anyhow!("runtime.attach_process requires a kernel-authenticated Unix peer pidfd")
    })
}

/// Runtime-supplied terminal completion received on `runtime.finalize_thread`.
///
/// `cost` is the runtime's own cost JSON (`{input_tokens, output_tokens,
/// total_usd}`); it is mapped into a [`FinalCost`] before finalization.
#[derive(Debug)]
struct RuntimeFinalizeParams {
    thread_id: String,
    status: ryeos_engine::contracts::ThreadTerminalStatus,
    outcome_code: Option<String>,
    result: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
    cost: Option<RuntimeFinalizeCost>,
    /// The runtime's structured outputs + warnings. Preserved into the canonical
    /// managed envelope so a detached follow child's return data survives to the
    /// parent's resume.
    outputs: serde_json::Value,
    warnings: Vec<String>,
}

struct RequiredNullable<T>(Option<T>);

impl<'de, T> serde::Deserialize<'de> for RequiredNullable<T>
where
    T: serde::de::DeserializeOwned,
{
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <serde_json::Value as serde::Deserialize>::deserialize(deserializer)?;
        serde_json::from_value(value)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeFinalizeParamsWire {
    thread_id: String,
    status: ryeos_engine::contracts::ThreadTerminalStatus,
    outcome_code: RequiredNullable<String>,
    result: RequiredNullable<serde_json::Value>,
    error: RequiredNullable<serde_json::Value>,
    cost: RequiredNullable<RuntimeFinalizeCost>,
    outputs: serde_json::Value,
    warnings: Vec<String>,
}

impl<'de> serde::Deserialize<'de> for RuntimeFinalizeParams {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = RuntimeFinalizeParamsWire::deserialize(deserializer)?;
        Ok(Self {
            thread_id: wire.thread_id,
            status: wire.status,
            outcome_code: wire.outcome_code.0,
            result: wire.result.0,
            error: wire.error.0,
            cost: wire.cost.0,
            outputs: wire.outputs,
            warnings: wire.warnings,
        })
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeFinalizeCost {
    input_tokens: u64,
    output_tokens: u64,
    /// Exact fixed-point USD (canonical decimal string on the callback wire);
    /// a JSON number is rejected at decode, same as `RuntimeCost::total_usd`.
    total_usd: ryeos_runtime::envelope::UsdNanos,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    basis: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "ryeos_runtime::envelope::UsageStatus::is_complete"
    )]
    usage_status: ryeos_runtime::envelope::UsageStatus,
}

fn final_cost_from_runtime(
    cost: &RuntimeFinalizeCost,
) -> std::result::Result<
    ryeos_engine::contracts::FinalCost,
    ryeos_runtime::envelope::RuntimeCostError,
> {
    let runtime_cost = ryeos_runtime::envelope::RuntimeCost {
        input_tokens: cost.input_tokens,
        output_tokens: cost.output_tokens,
        total_usd: cost.total_usd,
        basis: cost.basis.clone(),
        usage_status: cost.usage_status,
    };
    runtime_cost.validate()?;
    Ok(ryeos_engine::contracts::FinalCost::from_runtime(
        &runtime_cost,
        0,
        None,
        None,
    ))
}

async fn handle_finalize(
    params: &serde_json::Value,
    state: &AppState,
    launch_owner: &str,
    capability: &ryeos_app::callback_token::CallbackCapability,
) -> Result<serde_json::Value> {
    let params: RuntimeFinalizeParams =
        serde_json::from_value(params.clone()).context("invalid runtime.finalize_thread params")?;
    let final_cost = params
        .cost
        .as_ref()
        .map(final_cost_from_runtime)
        .transpose()
        .context("invalid runtime.finalize_thread cost")?;
    let raw_cost = params
        .cost
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .context("failed to encode validated runtime.finalize_thread cost")?;
    // Build the canonical managed envelope from the RAW runtime fields (raw cost,
    // outputs, warnings) BEFORE `completion` moves result/error, so a followed
    // child's structured return survives to the parent's resume.
    let managed_envelope = ryeos_app::thread_lifecycle::managed_runtime_envelope(
        &params.thread_id,
        params.status.as_str(),
        params.result.as_ref(),
        params.error.as_ref(),
        raw_cost.as_ref(),
        &params.outputs,
        &params.warnings,
    );
    let completion = ryeos_engine::contracts::ExecutionCompletion {
        launch_failure_diagnostic: None,
        status: params.status,
        outcome_code: params.outcome_code,
        result: params.result,
        error: params.error,
        artifacts: Vec::new(),
        final_cost,
        continuation_request: None,
        metadata: None,
    };
    // Terminal admission closes every nonterminal financial attempt first:
    // the accounting gate is fenced (releasing Reserved, conservatively
    // charging Issued) before terminal thread state commits, so a racing
    // reserve/issue callback loses to the fence inside the ledger.
    crate::accounting_terminal::fence_accounting_for_terminal(
        state,
        &params.thread_id,
        Some(launch_owner),
        ryeos_accounting::ReconciliationReason::OwnerGenerationFenced,
    )?;
    // A retained COW generation is part of terminal truth, not cleanup. Seal
    // it while this authenticated callback still blocks the managed runtime;
    // terminal state then commits the exact snapshot identity in the same
    // transition. Discard-only and borrowed executions return `None`.
    let prepared = ryeos_executor::execution::prepare_managed_runtime_terminal_project_result(
        state,
        capability,
        &completion.status,
    )
    .await;
    // A fold-back HEAD advance refused before any write is a terminal fact,
    // not a callback failure: the thread fails `head_advance_not_applied`
    // with the retained generation, and the managed envelope is rebuilt from
    // that failure so a parent following this child never resumes on the
    // runtime's success.
    let (completion, managed_envelope, pending_project_result, not_applied_generation) =
        match prepared {
            Ok(pending) => (completion, managed_envelope, pending, None),
            Err(error) => match ryeos_executor::execution::HeadAdvanceNotApplied::find(&error) {
                Some(not_applied) => {
                    tracing::warn!(
                        thread_id = %params.thread_id,
                        launch_owner,
                        error = %not_applied,
                        "managed runtime HEAD advance was not applied; failing with the retained generation"
                    );
                    let failed = not_applied.failed_completion(&completion);
                    let envelope = ryeos_app::thread_lifecycle::managed_runtime_envelope(
                        &params.thread_id,
                        failed.status.as_str(),
                        None,
                        failed.error.as_ref(),
                        raw_cost.as_ref(),
                        &serde_json::Value::Null,
                        &params.warnings,
                    );
                    (failed, envelope, None, Some(not_applied.retained.clone()))
                }
                None => {
                    tracing::error!(
                        thread_id = %params.thread_id,
                        launch_owner,
                        item_ref = capability.item_ref.as_deref().unwrap_or(""),
                        effective_definition_digest = capability
                            .effective_definition_digest
                            .as_deref()
                            .unwrap_or(""),
                        error = %format!("{error:#}"),
                        "failed to prepare managed runtime terminal project result"
                    );
                    return Err(error.context("prepare managed runtime terminal project result"));
                }
            },
        };
    // The retained generation joins the failed terminal, as it does for any
    // post-exit sealed result, so it stays reachable from thread history
    // after the workspace journal closes.
    let result_generation = pending_project_result
        .as_ref()
        .map(|pending| pending.generation())
        .or(not_applied_generation.as_ref());
    let finalized = state.threads.finalize_from_runtime_completion_owned(
        &params.thread_id,
        launch_owner,
        &completion,
        Some(managed_envelope),
        result_generation,
    )?;
    if let Some(pending) = pending_project_result {
        pending
            .publish()
            .context("release terminal project-generation recovery roots")?;
    }
    // Terminal thread state (the CAS publication) is durable; clear the
    // gate's terminal-publication marker. Startup recovery completes this if
    // we crash in between.
    if let Err(error) = crate::accounting_terminal::confirm_terminal_accounting_publication(
        state,
        &params.thread_id,
        launch_owner,
    ) {
        tracing::warn!(
            thread_id = %params.thread_id,
            %error,
            "terminal accounting publication confirmation failed; startup recovery will repair"
        );
    }
    // Terminal state is authoritative even while the wrapper remains alive.
    // Revoke both in-memory credential classes immediately; an already-admitted
    // concurrent request is still bounded by the StateStore lifecycle check.
    state
        .callback_tokens
        .invalidate_for_thread(&params.thread_id);
    state.thread_auth.invalidate_for_thread(&params.thread_id);
    serde_json::to_value(finalized).context("failed to encode runtime.finalize_thread result")
}

fn handle_get(params: &serde_json::Value, state: &AppState) -> Result<serde_json::Value> {
    let params: ThreadGetParams =
        serde_json::from_value(params.clone()).context("invalid runtime.get_thread params")?;
    match state.threads.get_thread(&params.thread_id)? {
        // This chain-rehydration surface is intentionally slim. Artifacts and
        // facets have their own bounded APIs; embedding their complete
        // collections here made a tiny predecessor lookup allocate an
        // arbitrarily large response.
        Some(thread) => serde_json::to_value(json!({
            "thread": thread,
            "result": state.threads.get_thread_result(&params.thread_id)?,
        }))
        .context("failed to encode runtime.get_thread result"),
        None => Ok(serde_json::Value::Null),
    }
}

/// The most result text `runtime.get_delegate` returns, in bytes.
const DELEGATE_RESULT_MAX_BYTES: usize = 4 * 1024;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegateGetParams {
    child_thread_id: String,
}

/// Cut `text` to at most `max` bytes on a UTF-8 boundary; the flag says whether
/// anything was cut.
fn bounded_text(text: String, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

/// `runtime.get_delegate`: the terminal state of a child the caller started
/// detached. The caller is the thread its token was minted for; the daemon's
/// own record of the child's launching action (its first caller's chain and
/// mode) decides, so a resumed or successor parent in the same chain can read
/// its delegate and another chain, even of the same owner, cannot. `status`
/// and `outcome_code` come from the daemon's terminal record, never from the
/// child's text; `result_text` is that record's result or error, bounded.
fn handle_get_delegate(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow!("runtime.get_delegate requires a callback capability"))?;
    let params: DelegateGetParams =
        serde_json::from_value(params.clone()).context("invalid runtime.get_delegate params")?;
    let not_your_child = || json!({"error": {"code": "not_your_child"}});
    let caller_chain = state
        .state_store
        .get_thread(&cap.thread_id)?
        .map(|detail| detail.chain_root_id)
        .ok_or_else(|| anyhow!("callback capability thread not found: {}", cap.thread_id))?;
    let Some(intent) = state
        .state_store
        .get_runtime_action_intent_by_child(&params.child_thread_id)?
    else {
        return Ok(not_your_child());
    };
    if intent.chain_root_id != caller_chain
        || intent.mode != ryeos_app::runtime_db::RuntimeActionMode::Detached
    {
        return Ok(not_your_child());
    }
    let Some(thread) = state.threads.get_thread(&params.child_thread_id)? else {
        return Ok(not_your_child());
    };
    // `continued` is a handoff to a successor, not an end.
    let settled =
        ryeos_state::objects::ThreadStatus::from_str_lossy(&thread.status).is_some_and(|status| {
            status.is_terminal() && status != ryeos_state::objects::ThreadStatus::Continued
        });
    let record = if settled {
        state.threads.get_thread_result(&params.child_thread_id)?
    } else {
        None
    };
    let (outcome_code, text) = match record {
        Some(record) => {
            let text = record
                .result
                .or(record.error)
                .map(|value| match value {
                    serde_json::Value::String(text) => text,
                    other => other.to_string(),
                })
                .unwrap_or_default();
            (record.outcome_code, text)
        }
        None => (None, String::new()),
    };
    let (result_text, truncated) = bounded_text(text, DELEGATE_RESULT_MAX_BYTES);
    Ok(json!({
        "child_thread_id": params.child_thread_id,
        "status": thread.status,
        "settled": settled,
        "outcome_code": outcome_code,
        "result_text": result_text,
        "truncated": truncated,
    }))
}

/// Auto-launch a machine continuation successor after a limit cut-off handoff.
///
/// Autonomous machine continuation is always-on: the chain-depth cap enforced at
/// create time (`create_machine_continuation`) bounds an autonomous run, so an
/// unbounded chain can no longer form and there is nothing to gate. The successor
/// row, chain link, and authoritative audit are recorded by the continuation
/// lifecycle; this moves the exact prepared authority into the launch task.
///
/// Spawned daemon-side (NOT from the dying runtime — a lifecycle hazard) after
/// the source is settled `continued` and the state-store write lock has dropped.
/// The prepared carrier already owns the launch claim reserved before the
/// successor became visible, so queue latency cannot expose an unshielded
/// `created` row to live reconciliation.
/// Whether the successor a continuation just created is a parked run: its
/// source was stopped before a step its owner's grant no longer holds. The
/// wait moves to the successor, which stays unlaunched until the resume sweep
/// judges the step again. A wait that cannot be read or moved keeps the
/// successor unlaunched too; the sweep moves it and owns the launch.
fn continuation_is_parked(
    state: &AppState,
    params: &serde_json::Value,
    result: &serde_json::Value,
) -> bool {
    let (Some(source), Some(successor)) = (
        params.get("thread_id").and_then(|v| v.as_str()),
        result.get("successor_thread_id").and_then(|v| v.as_str()),
    ) else {
        return false;
    };
    match ryeos_app::run_stop::successor_is_parked(state, source, successor) {
        Ok(parked) => {
            if parked {
                tracing::info!(
                    source_thread_id = %source,
                    successor_thread_id = %successor,
                    "machine continuation: run parked before a step its owner's grant no longer holds"
                );
            }
            parked
        }
        Err(error) => {
            tracing::error!(
                source_thread_id = %source,
                successor_thread_id = %successor,
                error = %format!("{error:#}"),
                "machine continuation: could not read the source's run authority wait; leaving the successor to the resume sweep"
            );
            true
        }
    }
}

fn spawn_machine_continuation_launch(
    state: &AppState,
    result: &serde_json::Value,
    prepared: ryeos_executor::execution::launch::PreparedMachineSuccessorLaunch,
) {
    let Some(successor_id) = result
        .get("successor_thread_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        tracing::warn!("machine continuation: result missing successor_thread_id; not launching");
        return;
    };
    let st = state.clone();
    // The launch future is built on this worker's stack before the task
    // takes it; its claim-and-run state machine is boxed so that build costs
    // a pointer here rather than the whole successor launch.
    let launch = state.state_tasks.spawn(async move {
        use ryeos_executor::execution::launch::SuccessorLaunchOutcome;
        // Feature-only qualification boundary, placed where the real window is.
        // The shutdown drain waits for launch claims, so while this task owns
        // its claim the drain covers it. The claim is released as soon as the
        // task lets it go, and from then until the task's own captures drop it
        // still holds the application state, and with it the live Store. The
        // boundary releases the claim first and then parks holding the state,
        // so an orderly stop is proven to land in exactly that window.
        #[cfg(feature = "crash-qualification-test-support")]
        if runtime_phase_cut::selects(runtime_phase_cut::SUCCESSOR_LAUNCH_PHASE) {
            drop(prepared);
            let _state = &st;
            let ended = runtime_phase_cut::reach_in_daemon(
                runtime_phase_cut::SUCCESSOR_LAUNCH_PHASE,
                &st.state_tasks,
            )
            .await;
            tracing::info!(
                successor_id = %successor_id,
                outcome = ?ended.map_err(|error| error.to_string()),
                "machine continuation: successor launch ended by daemon shutdown before it began"
            );
            return;
        }
        match Box::pin(
            ryeos_executor::execution::launch::launch_prepared_machine_successor(
                st,
                &successor_id,
                prepared,
            ),
        )
        .await
        {
            Ok(SuccessorLaunchOutcome::Launched(_)) => {}
            Ok(SuccessorLaunchOutcome::Skipped(reason)) => {
                tracing::debug!(
                    successor_id = %successor_id,
                    reason,
                    "machine continuation: successor launch skipped"
                );
            }
            Err(err) => {
                tracing::error!(
                    successor_id = %successor_id,
                    error = %err,
                    "machine continuation: successor launch failed"
                );
            }
        }
    });
    if launch.is_err() {
        // Shutdown closed the tracker. The launch future was dropped unrun and
        // dropping it released the successor's launch claim, so the successor
        // row is as if never launched and the next start recovers it.
        tracing::info!(
            "machine continuation: successor launch not started, daemon is shutting down"
        );
    }
}

/// A typed launch refusal keeps its type as the error root, so the caller
/// sees its code; every other preparation failure is carried as is.
fn continuation_preparation_error(
    error: ryeos_executor::execution::launch::BuildAndLaunchError,
) -> anyhow::Error {
    match error {
        ryeos_executor::execution::launch::BuildAndLaunchError::LaunchPreparation(refusal) => {
            anyhow::Error::new(*refusal)
        }
        other => anyhow::Error::new(other),
    }
}

/// Whether a parked source's successor preparation was refused for the
/// grant narrowing that parked it, so the successor waits unprepared.
fn parks_at_continuation(refusal: &ryeos_executor::dispatch_error::DispatchError) -> bool {
    matches!(
        refusal,
        ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden { code, .. }
            if ryeos_app::run_stop::continuation_waits_on_grant(code)
    )
}

/// Cut the machine continuation a running source asks for. Its successor is
/// prepared, and so admitted against the owner's live grant, before the
/// continuation commits. A source parked before a step its owner's grant no
/// longer holds is the one exception: preparation refuses it for the very
/// narrowing that parked it, so its successor is recorded from the
/// continuation seed alone, with no prepared launch, and the resume sweep
/// prepares it through the full launch gate when the owner holds the step
/// again.
async fn handle_request_continuation(
    params: &serde_json::Value,
    state: &AppState,
) -> Result<(
    serde_json::Value,
    Option<ryeos_executor::execution::launch::PreparedMachineSuccessorLaunch>,
)> {
    let params: ThreadContinuationParams = serde_json::from_value(params.clone())
        .context("invalid runtime.request_continuation params")?;
    let resume_context = state
        .state_store
        .get_launch_metadata(&params.thread_id)?
        .and_then(|metadata| metadata.resume_context)
        .ok_or_else(|| {
            anyhow!(
                "source thread {} has no captured ResumeContext",
                params.thread_id
            )
        })?;
    let successor_thread_id = ryeos_app::thread_lifecycle::new_thread_id();
    let source_parked = state
        .state_store
        .run_authority_wait(&params.thread_id)?
        .is_some();
    let prepared = match ryeos_executor::execution::launch::prepare_machine_successor_launch(
        state,
        &successor_thread_id,
        &resume_context,
        &params.thread_id,
    )
    .await
    {
        Ok(prepared) => Some(prepared),
        Err(ryeos_executor::execution::launch::BuildAndLaunchError::LaunchPreparation(refusal))
            if source_parked && parks_at_continuation(&refusal) =>
        {
            tracing::info!(
                source_thread_id = %params.thread_id,
                successor_thread_id = %successor_thread_id,
                refusal = %refusal,
                "machine continuation of a parked run: successor recorded unprepared; the resume sweep prepares it"
            );
            None
        }
        Err(error) => return Err(continuation_preparation_error(error)),
    };
    let (launch_metadata, initial_events) = match &prepared {
        Some(prepared) => (
            prepared.launch_metadata().clone(),
            prepared.initial_audit_events()?,
        ),
        None => (
            ryeos_executor::execution::launch::parked_machine_successor_metadata(
                state,
                &resume_context,
                &params.thread_id,
            )?,
            Vec::new(),
        ),
    };
    let result = state.threads.request_continuation_with_events(
        &params,
        &successor_thread_id,
        &resume_context,
        &launch_metadata,
        initial_events,
    )?;
    let encoded = serde_json::to_value(result)
        .context("failed to encode runtime.request_continuation result")?;
    Ok((
        encoded,
        prepared.map(|prepared| prepared.with_persisted_birth_audit()),
    ))
}

/// The node's signed `event_storage` policy, which decides the class every
/// runtime-appended event is stored under.
fn event_storage_policy(
    state: &AppState,
) -> Result<&ryeos_node_runtime::node_policy::sections::event_storage::EventStoragePolicy> {
    state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::event_storage::EventStoragePolicy>()
}

/// The node's signed `thread_attachments` policy, which bounds the
/// attachments a runtime may store with an event append.
fn thread_attachments_policy(
    state: &AppState,
) -> Result<&ryeos_node_runtime::node_policy::sections::thread_attachments::ThreadAttachmentsPolicy>
{
    state.node_policy.require::<
        ryeos_node_runtime::node_policy::sections::thread_attachments::ThreadAttachmentsPolicy,
    >()
}

/// Refuse event types a thread under a workload ceiling may not append,
/// before anything is written.
fn authorize_append_under_thread_ceiling<'a>(
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
    event_types: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let Some(cap) = cap else {
        return Ok(());
    };
    ryeos_app::callback_token::authorize_event_types_under_thread_ceiling(
        &cap.thread_ceiling,
        event_types,
    )
    .map_err(|refusal| {
        anyhow::Error::new(
            ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                code: refusal.code.to_owned(),
                message: refusal.message,
                binding: None,
            },
        )
    })
}

fn handle_append_event(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let params: EventAppendParams =
        serde_json::from_value(params.clone()).context("invalid events.append params")?;
    authorize_append_under_thread_ceiling(cap, [params.event.event_type.as_str()])?;
    let persisted = state.events.append(
        &params,
        event_storage_policy(state)?,
        thread_attachments_policy(state)?,
    )?;
    // Publish AFTER persistence so live subscribers receive the same
    // chain_seq the event store recorded. Persistence-first is the
    // contract; SSE consumers replay from the event store on lag.
    state
        .event_streams
        .publish(&persisted.thread_id, persisted.clone());
    serde_json::to_value(persisted).context("failed to encode events.append result")
}

fn handle_append_event_batch(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let params: EventAppendBatchParams =
        serde_json::from_value(params.clone()).context("invalid events.append_batch params")?;
    authorize_append_under_thread_ceiling(
        cap,
        params.events.iter().map(|event| event.event_type.as_str()),
    )?;
    let result = state.events.append_batch(
        &params,
        event_storage_policy(state)?,
        thread_attachments_policy(state)?,
    )?;
    // Publish the whole batch in persisted order under one hub-lock acquire:
    // each thread's lane sees its events in order, and the firehose sees the
    // batch contiguously without interleaving a concurrent publisher.
    state.event_streams.publish_ordered(&result.persisted);
    serde_json::to_value(result).context("failed to encode events.append_batch result")
}

fn handle_replay_events(params: &serde_json::Value, state: &AppState) -> Result<serde_json::Value> {
    // A runtime never names the byte budget: its pages take the shared one
    // the daemon read from the signed replay item at start.
    let mut params = params
        .as_object()
        .cloned()
        .context("invalid events.replay params: not an object")?;
    anyhow::ensure!(
        !params.contains_key("byte_budget"),
        "invalid events.replay params: a runtime does not name the byte budget"
    );
    params.insert(
        "byte_budget".to_owned(),
        serde_json::Value::from(state.events.shared_replay_budget()?),
    );
    let params: EventReplayParams = serde_json::from_value(serde_json::Value::Object(params))
        .context("invalid events.replay params")?;
    if params.limit == 0 || params.limit > MAX_RUNTIME_REPLAY_PAGE_LIMIT {
        anyhow::bail!(
            "runtime events.replay limit must be between 1 and {}",
            MAX_RUNTIME_REPLAY_PAGE_LIMIT
        );
    }
    serde_json::to_value(state.events.replay(&params)?)
        .context("failed to encode events.replay result")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadAttachmentParams {
    thread_id: String,
    attachment: String,
}

/// `runtime.read_attachment` — the media type and bytes of one stored
/// attachment named by an event of the caller's chain. Meaning-blind: the
/// daemon neither knows nor cares what the bytes are.
fn handle_read_attachment(
    params: &serde_json::Value,
    state: &AppState,
    callback_cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    use base64::Engine as _;
    let params: ReadAttachmentParams =
        serde_json::from_value(params.clone()).context("invalid runtime.read_attachment params")?;
    // The thread the read names must sit in the caller's own chain. The check
    // is made here on that thread alone, whatever else the request carried.
    let cap = callback_cap.ok_or_else(|| anyhow!("runtime.read_attachment needs a callback"))?;
    authorize_chain_read(cap, &json!({ "thread_id": params.thread_id }), state)?;
    let stored = state
        .events
        .read_attachment(&params.thread_id, &params.attachment)?;
    Ok(json!({
        "media_type": stored.media_type,
        "byte_length": stored.bytes.len(),
        "bytes_b64": base64::engine::general_purpose::STANDARD.encode(&stored.bytes),
    }))
}

/// Judge each drained input again by the one check, in order. An input is
/// handed on only when its queued act answers `Delivered`, which it does only
/// after its outcome is on the chain; a refused input is dropped with its
/// refusal recorded; an input the node could not judge (and every one behind
/// it, to keep order) goes back to the front of the queue for the next boundary.
fn judge_staged_inputs(
    state: &AppState,
    thread_id: &str,
    drained: Vec<ryeos_state::objects::LiveInput>,
    judge: &dyn Fn(&ryeos_state::objects::LiveInput) -> Result<ryeos_app::queued_acts::Judgement>,
) -> Result<Vec<ryeos_state::objects::LiveInput>> {
    use ryeos_app::queued_acts::Judgement;
    let mut delivered = Vec::new();
    let mut dropped = 0usize;
    let mut rest = drained.into_iter();
    while let Some(input) = rest.next() {
        match judge(&input) {
            Ok(Judgement::Delivered) => delivered.push(input),
            Ok(Judgement::Refused(_)) => dropped += 1,
            Ok(Judgement::Unavailable(_)) => {
                let mut held_back = vec![input];
                held_back.extend(rest);
                state.live_input.restore_front(thread_id, held_back);
                break;
            }
            // A failed read or append is an availability failure, not a reason
            // to discard work: what was judged delivered is handed on (its
            // outcome is already on the chain) and the rest stays staged.
            Err(error) => {
                tracing::warn!(thread_id, error = %format!("{error:#}"), "judge a staged input again failed; keeping it staged");
                let mut held_back = vec![input];
                held_back.extend(rest);
                state.live_input.restore_front(thread_id, held_back);
                break;
            }
        }
    }
    state.live_input.ack_drained(thread_id, dropped);
    Ok(delivered)
}

/// `runtime.poll_input` — poll-and-persist staged operator inputs for a running
/// thread. The queue is daemon-side scratch; this is the ONLY place a queued
/// input becomes a durable braid event.
///
/// Contract: drain FIFO → append indexed `cognition_in` (content only) through
/// the running-guarded path → return the persisted inputs for the runtime to
/// fold. The guard is the terminal-safety anchor: if the thread is no longer
/// running, the append is a no-op and the drained items are discarded (never a
/// `cognition_in` after terminal). A signed-head readback distinguishes an
/// exact postcommit acknowledgement failure from a proven precommit failure;
/// only the latter restores the drained inputs for retry.
fn handle_poll_input(params: &serde_json::Value, state: &AppState) -> Result<serde_json::Value> {
    let thread_id = params
        .get("thread_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing thread_id on runtime.poll_input"))?
        .to_owned();
    let Some(detail) = state.state_store.get_thread(&thread_id)? else {
        return Ok(json!({ "inputs": [] }));
    };
    // Every staged input is judged again by the one check: it is handed on
    // only through `deliver_queued_act`.
    handle_poll_input_judged(params, state, &|input| match input.queued_chain_seq {
        Some(seq) => ryeos_app::queued_acts::deliver_queued_act(
            state,
            &detail.chain_root_id,
            &thread_id,
            seq,
        ),
        None => Err(anyhow!("a staged operator input has no queued-act record")),
    })
}

/// The poll with its per-input judgement supplied. Production reaches it only
/// through [`handle_poll_input`]; a test of the queue's own mechanics passes a
/// judgement that delivers.
fn handle_poll_input_judged(
    params: &serde_json::Value,
    state: &AppState,
    judge: &dyn Fn(&ryeos_state::objects::LiveInput) -> Result<ryeos_app::queued_acts::Judgement>,
) -> Result<serde_json::Value> {
    let thread_id = params
        .get("thread_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing thread_id on runtime.poll_input"))?;

    // Resolve the chain root BEFORE draining so a lookup failure can't strand
    // drained input — nothing has been drained yet. If the thread vanished there
    // is nowhere to persist.
    let Some(detail) = state.state_store.get_thread(thread_id)? else {
        return Ok(json!({ "inputs": [] }));
    };

    let pending = judge_staged_inputs(state, thread_id, state.live_input.drain(thread_id), judge)?;
    if pending.is_empty() {
        return Ok(json!({ "inputs": [] }));
    }
    let n = pending.len();

    // Encode the response BEFORE persisting: a serialize failure must restore the
    // drained items (releasing the in-flight reservation), never leave durable
    // `cognition_in` the runtime never receives.
    let inputs_value = match serde_json::to_value(&pending) {
        Ok(v) => v,
        Err(e) => {
            state.live_input.restore_front(thread_id, pending);
            return Err(anyhow::Error::new(e).context("failed to encode poll_input inputs"));
        }
    };
    let response = json!({ "inputs": inputs_value });
    let response_bytes = match serde_json::to_vec(&response) {
        Ok(bytes) => bytes.len(),
        Err(error) => {
            state.live_input.restore_front(thread_id, pending);
            return Err(anyhow::Error::new(error).context("failed to size poll_input response"));
        }
    };
    if response_bytes > MAX_LIVE_INPUT_POLL_RESPONSE_BYTES {
        state.live_input.restore_front(thread_id, pending);
        anyhow::bail!(
            "runtime.poll_input response is {response_bytes} bytes; maximum is {MAX_LIVE_INPUT_POLL_RESPONSE_BYTES}"
        );
    }

    // A steer is a `cognition_in` with origin `input` and one text part.
    // The intent is a delivery concern, not part of the braid. Indexed
    // (durable) so resume folds it in order.
    let encoded: Result<Vec<ryeos_app::state_store::NewEventRecord>> = pending
        .iter()
        .map(|input| {
            let live_input =
                ryeos_runtime::cognition::CognitionInput::text("input", input.content.clone());
            live_input.validate()?;
            Ok(ryeos_app::state_store::NewEventRecord {
                event_type: "cognition_in".to_string(),
                storage_class: "indexed".to_string(),
                payload: ryeos_runtime::cognition::to_payload(&live_input)?,
            })
        })
        .collect();
    let events = match encoded {
        Ok(events) => events,
        Err(error) => {
            state.live_input.restore_front(thread_id, pending);
            return Err(error.context("failed to encode a live input as cognition_in"));
        }
    };

    match state
        .threads
        .append_thread_events(&detail.chain_root_id, thread_id, &events)
    {
        // Persisted while running — release the reservation and hand the inputs
        // back for the loop to fold.
        Ok(Some(_persisted)) => {
            state.live_input.ack_drained(thread_id, n);
            Ok(response)
        }
        // Not running (terminal) — discard and release the reservation. The
        // queue close at finalize already cleared queued items; this drops
        // anything that raced in.
        Ok(None) => {
            state.live_input.ack_drained(thread_id, n);
            Ok(json!({ "inputs": [] }))
        }
        // A failure whose signed-head state could not be proven either exact or
        // absent must never replay the batch: it may already be durable. Drop
        // the in-flight reservation and fail closed so continuation/recovery,
        // rather than a duplicate cognition_in append, is the recourse.
        Err(e) => {
            let commit_uncertain = e
                .chain()
                .any(|cause| cause.is::<ryeos_app::state_store::EventAppendCommitUncertain>());
            if commit_uncertain {
                state.live_input.ack_drained(thread_id, n);
            } else {
                // Authoritative readback proved the attempted batch absent (or
                // the write was rejected before it could begin).
                state.live_input.restore_front(thread_id, pending);
            }
            Err(e)
        }
    }
}

fn handle_bundle_events_append(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: BundleEventAppendParams =
        serde_json::from_value(params.clone()).context("invalid bundle_events.append params")?;
    serde_json::to_value(BundleEventService::append(
        &state.state_store,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode bundle_events.append result")
}

fn handle_bundle_events_read_chain(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: BundleEventReadChainParams = serde_json::from_value(params.clone())
        .context("invalid bundle_events.read_chain params")?;
    serde_json::to_value(BundleEventService::read_chain(
        &state.state_store,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode bundle_events.read_chain result")
}

fn handle_bundle_events_scan(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: BundleEventScanParams =
        serde_json::from_value(params.clone()).context("invalid bundle_events.scan params")?;
    serde_json::to_value(BundleEventService::scan(
        &state.state_store,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode bundle_events.scan result")
}

fn handle_bundle_events_materialize_attachment(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: BundleEventMaterializeAttachmentParams = serde_json::from_value(params.clone())
        .context("invalid bundle_events.materialize_attachment params")?;
    serde_json::to_value(BundleEventService::materialize_attachment(
        &state.state_store,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode bundle_events.materialize_attachment result")
}

fn handle_runtime_vault_put(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: RuntimeVaultPutParams =
        serde_json::from_value(params.clone()).context("invalid vault.put params")?;
    serde_json::to_value(RuntimeVaultService::put(
        &state.vault,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode vault.put result")
}

fn handle_runtime_vault_get(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: RuntimeVaultRefParams =
        serde_json::from_value(params.clone()).context("invalid vault.get params")?;
    serde_json::to_value(RuntimeVaultService::get(
        &state.vault,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode vault.get result")
}

fn handle_runtime_vault_delete(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: RuntimeVaultRefParams =
        serde_json::from_value(params.clone()).context("invalid vault.delete params")?;
    serde_json::to_value(RuntimeVaultService::delete(
        &state.vault,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode vault.delete result")
}

fn handle_runtime_vault_list(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let params: RuntimeVaultListParams =
        serde_json::from_value(params.clone()).context("invalid vault.list params")?;
    serde_json::to_value(RuntimeVaultService::list(
        &state.vault,
        &state.authorizer,
        cap,
        params,
    )?)
    .context("failed to encode vault.list result")
}

fn handle_runtime_request_input(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    ryeos_app::input_request_callback::request_input(state, cap, params).map_err(|refusal| {
        match refusal {
            ryeos_app::input_request::InputRefusal::Refused { code, message } => {
                anyhow::Error::new(
                    ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                        code: code.to_owned(),
                        message,
                        binding: None,
                    },
                )
            }
            ryeos_app::input_request::InputRefusal::Unavailable(reason) => {
                anyhow!("input request unavailable: {reason}")
            }
        }
    })
}

fn handle_runtime_author_item(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
    thread_auth: Option<&ryeos_app::callback_token::ThreadAuthState>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let thread_auth = thread_auth.ok_or_else(|| anyhow::anyhow!("missing thread auth state"))?;
    let params: RuntimeAuthorItemParams =
        serde_json::from_value(params.clone()).context("invalid runtime.author_item params")?;
    let authoring = RuntimeItemAuthorService::load_authoring_identity(&state.config.app_root)?;
    let heads = ryeos_node_runtime::item_revision::RevisionHeads::for_writer(
        &state.config.app_root,
        &state.identity,
    )
    .with_keys(std::sync::Arc::new(
        ryeos_app::project_registry::RegistryKeys::new(
            &state.config.app_root,
            state.identity.verifying_key().clone(),
        ),
    ));
    let revisions = state.event_streams.item_revisions().clone();
    let cursor = ryeos_app::item_revised::PublishedHeads::open(&state.config.app_root);
    let announce = move |change: ryeos_app::item_revised::RevisedAt| {
        // The identity the registry holds for the checkout the revision was
        // made in, which is what admitted the checkout; never the caller's key.
        let identity =
            ryeos_app::live_project_path::registered_identity_for_checkout(state, &change.root);
        ryeos_app::item_revised::announce(&revisions, &cursor, identity, change);
    };
    serde_json::to_value(RuntimeItemAuthorService::author(
        &authoring,
        &state.authorizer,
        cap,
        thread_auth,
        &heads,
        &announce,
        params,
    )?)
    .context("failed to encode runtime.author_item result")
}

fn handle_runtime_project_snapshot(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
    thread_auth: Option<&ryeos_app::callback_token::ThreadAuthState>,
) -> Result<serde_json::Value> {
    let cap = cap.ok_or_else(|| anyhow::anyhow!("missing callback capability"))?;
    let thread_auth = thread_auth.ok_or_else(|| anyhow::anyhow!("missing thread auth state"))?;
    let params: RuntimeProjectSnapshotRequest = serde_json::from_value(params.clone())
        .context("invalid runtime.project_snapshot params")?;
    RuntimeProjectSnapshotService::execute(state, cap, thread_auth, params)
}

async fn handle_submit_command(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let cap =
        cap.ok_or_else(|| anyhow!("runtime.submit_command requires a callback capability"))?;
    let params: CommandSubmitParams =
        serde_json::from_value(params.clone()).context("invalid commands.submit params")?;
    let thread_id = params.thread_id.clone();
    let command_type = params.command_type.clone();
    let record = state.commands.submit(&params)?;

    // Same daemon-side enforcement as the API `commands.submit`: a cancel/kill
    // submitted over the runtime callback signals the target and cascades to its
    // live descendants, so both entry points behave identically. Logged, not
    // raised — the command is already enqueued.
    let stop_mode = match command_type.as_str() {
        "kill" => Some((
            ryeos_app::cascade::CascadeMode::Hard,
            ryeos_app::state_store::StopIntent::Kill,
        )),
        "cancel" => Some((
            ryeos_app::cascade::CascadeMode::Graceful,
            ryeos_app::state_store::StopIntent::Cancel,
        )),
        _ => None,
    };
    if let Some((mode, intent)) = stop_mode {
        // The requester is the thread whose callback capability made the
        // call, never anything the parameters state.
        let request = ryeos_app::state_store::StopRequest::new(
            intent,
            ryeos_app::state_store::StopRequestOrigin::Explicit,
            ryeos_app::state_store::StopRequester::Thread(cap.thread_id.clone()),
        );
        let stop_state = state.clone();
        let stop_thread_id = thread_id.clone();
        let stop_result = tokio::task::spawn_blocking(move || {
            ryeos_app::cascade::stop_thread_and_descendants(
                &stop_state,
                &stop_thread_id,
                mode,
                &request,
            )
        })
        .await;
        match stop_result {
            Ok(Ok((report, cancelled_roots))) => {
                if !cancelled_roots.is_empty() {
                    ryeos_executor::execution::launch::kick_launch_window_after_discard(state);
                }
                for root in cancelled_roots {
                    ryeos_executor::execution::launch::kick_follow_resume_if_ready(state, &root);
                }
                tracing::info!(thread_id = %thread_id, command_type = %command_type,
                    report = %report, "cancel/kill signalled target and descendants");
            }
            Ok(Err(e)) => tracing::warn!(
                thread_id = %thread_id,
                command_type = %command_type,
                error = %e,
                "cancel/kill stop failed on runtime submit_command"
            ),
            Err(e) => tracing::warn!(
                thread_id = %thread_id,
                command_type = %command_type,
                error = %e,
                "cancel/kill stop worker failed on runtime submit_command"
            ),
        }
    }

    serde_json::to_value(record).context("failed to encode commands.submit result")
}

fn handle_claim_commands(
    params: &serde_json::Value,
    state: &AppState,
) -> Result<serde_json::Value> {
    let params: CommandClaimParams =
        serde_json::from_value(params.clone()).context("invalid commands.claim params")?;
    serde_json::to_value(state.commands.claim(&params)?)
        .context("failed to encode commands.claim result")
}

/// Runtime-facing params for `runtime.complete_command`. Unlike the service-side
/// `CommandCompleteParams`, it carries `thread_id` — validated against the
/// callback token at the exact-thread trust boundary before this handler runs —
/// which is then dropped when mapping to the service params.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeCompleteCommandParams {
    thread_id: String,
    command_id: i64,
    status: String,
    #[serde(default)]
    result: Option<serde_json::Value>,
}

fn handle_complete_command(
    params: &serde_json::Value,
    state: &AppState,
) -> Result<serde_json::Value> {
    let rt: RuntimeCompleteCommandParams = serde_json::from_value(params.clone())
        .context("invalid runtime.complete_command params")?;
    // Trust boundary: the callback token was validated against `rt.thread_id`,
    // but `command_id` is a global autoincrement. Confirm the command belongs to
    // this thread before settling it — otherwise a runtime holding a valid token
    // for its OWN thread could settle, or inject a `result` into, another
    // thread's command, and that forged record would be delivered to the
    // victim's `commands.wait`. A command's thread binding is immutable, so this
    // read-then-settle is not a TOCTOU.
    match state.state_store.get_command(rt.command_id)? {
        Some(existing) if existing.thread_id == rt.thread_id => {}
        Some(_) => anyhow::bail!(
            "command {} does not belong to thread {}",
            rt.command_id,
            rt.thread_id
        ),
        None => anyhow::bail!("command {} not found", rt.command_id),
    }
    let complete = CommandCompleteParams {
        command_id: rt.command_id,
        status: rt.status,
        result: rt.result,
    };
    let record = state.commands.complete(&complete)?;
    // Wake any `commands.wait` blocked on this command's settlement. Publish
    // after the row is durably updated so a woken waiter reads a consistent
    // terminal row.
    ryeos_app::command_hub::global().publish(&record);
    serde_json::to_value(record).context("failed to encode runtime.complete_command result")
}

fn handle_publish_artifact(
    params: &serde_json::Value,
    state: &AppState,
) -> Result<serde_json::Value> {
    let params: ArtifactPublishParams =
        serde_json::from_value(params.clone()).context("invalid artifacts.publish params")?;
    let artifact = state.threads.publish_artifact(&params)?;
    serde_json::to_value(artifact).context("failed to encode artifacts.publish result")
}

fn handle_publish_state_anchor(
    params: &serde_json::Value,
    state: &AppState,
) -> Result<serde_json::Value> {
    let params: StateAnchorPublishParams = serde_json::from_value(params.clone())
        .context("invalid runtime.publish_state_anchor params")?;
    let publication = state.threads.publish_state_anchor(&params)?;
    serde_json::to_value(publication)
        .context("failed to encode runtime.publish_state_anchor result")
}

fn handle_publish_project_observation(
    params: &serde_json::Value,
    state: &AppState,
    cap: Option<&ryeos_app::callback_token::CallbackCapability>,
) -> Result<serde_json::Value> {
    let params: ryeos_runtime::ProjectObservationPublishParams =
        serde_json::from_value(params.clone())
            .context("invalid runtime.publish_project_observation params")?;
    let cap = cap.ok_or_else(|| anyhow!("project observation requires callback authority"))?;
    let source_definition_ref = cap
        .item_ref
        .as_deref()
        .ok_or_else(|| anyhow!("project observation source has no admitted item identity"))?;
    if !source_definition_ref.starts_with("graph:") {
        anyhow::bail!("project observations may be published only by an admitted graph runtime");
    }
    let source_effective_definition_digest = cap
        .effective_definition_digest
        .as_deref()
        .ok_or_else(|| anyhow!("project observation source has no effective definition digest"))?;
    let publication = state.threads.publish_project_observation(
        &params,
        source_definition_ref,
        source_effective_definition_digest,
    )?;
    serde_json::to_value(publication)
        .context("failed to encode runtime.publish_project_observation result")
}

fn handle_get_facets(params: &serde_json::Value, state: &AppState) -> Result<serde_json::Value> {
    let thread_id = params
        .get("thread_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("missing thread_id"))?;
    let facets = state.state_store.get_facets(thread_id)?;
    let facets_map: std::collections::HashMap<&str, &str> = facets
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    serde_json::to_value(facets_map).context("failed to encode facets")
}

#[cfg(test)]
#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn a_delegate_read_is_unrestricted_and_not_a_chain_read() {
        assert!(is_unrestricted_runtime_read_method("runtime.get_delegate"));
        // It is not authorized by the chain-read rule: a delegate is its own chain.
        assert!(!is_chain_read_method("runtime.get_delegate"));
    }

    #[test]
    fn delegate_result_text_is_cut_on_a_utf8_boundary_and_says_so() {
        let (kept, truncated) = bounded_text("short".to_string(), 16);
        assert_eq!((kept.as_str(), truncated), ("short", false));
        let text = "é".repeat(10);
        let (kept, truncated) = bounded_text(text, 5);
        assert!(truncated);
        assert_eq!(kept, "éé");
        assert!(kept.len() <= 5);
        let exact = "a".repeat(DELEGATE_RESULT_MAX_BYTES);
        assert!(!bounded_text(exact, DELEGATE_RESULT_MAX_BYTES).1);
        let over = "a".repeat(DELEGATE_RESULT_MAX_BYTES + 1);
        let (kept, truncated) = bounded_text(over, DELEGATE_RESULT_MAX_BYTES);
        assert!(truncated && kept.len() == DELEGATE_RESULT_MAX_BYTES);
    }

    #[test]
    fn continuation_preparation_refusal_keeps_its_typed_code_as_error_root() {
        use ryeos_executor::dispatch_error::DispatchError;
        use ryeos_executor::execution::launch::BuildAndLaunchError;
        let error = super::continuation_preparation_error(BuildAndLaunchError::LaunchPreparation(
            Box::new(DispatchError::LaunchPolicyForbidden {
                code: ryeos_executor::execution::runner::RESUME_PROJECT_NOT_ADMITTED.to_owned(),
                message: "checkout is not registered".to_owned(),
                binding: None,
            }),
        ));
        assert!(matches!(
            error.downcast_ref::<DispatchError>(),
            Some(DispatchError::LaunchPolicyForbidden { code, .. })
                if code == "resume_project_not_admitted"
        ));
        let other = super::continuation_preparation_error(BuildAndLaunchError::Internal(
            anyhow::anyhow!("unrelated"),
        ));
        assert!(other.downcast_ref::<DispatchError>().is_none());
        assert!(other.downcast_ref::<BuildAndLaunchError>().is_some());
    }

    use super::*;
    use crate::config::Config;
    use crate::uds::protocol::RpcError;
    use ryeos_app::callback_token::CallbackCapabilityStore;
    use ryeos_app::command_service::CommandService;
    use ryeos_app::event_store_service::EventStoreService;
    use ryeos_app::event_stream::{DEFAULT_EVENT_STREAM_CAPACITY, ThreadEventHub};
    use ryeos_app::kind_profiles::{KindProfileRegistry, ThreadKindProfile};
    use ryeos_app::state::AppState;
    use ryeos_app::state_store::NewThreadRecord;
    use ryeos_app::thread_lifecycle::{
        ThreadCreateParams, ThreadFinalizeParams, ThreadLifecycleService,
    };
    use ryeos_app::write_barrier::WriteBarrier;
    use ryeos_node_runtime::identity::NodeIdentity;
    use std::sync::Arc;
    use std::time::Instant;
    use tempfile::TempDir;

    #[test]
    fn scoped_child_start_and_observe_have_distinct_admission_classes() {
        assert!(is_running_runtime_mutation(
            "runtime.consumer_verification_start"
        ));
        assert!(!is_sensitive_runtime_read_method(
            "runtime.consumer_verification_start"
        ));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.consumer_verification_start"
        ));
        assert!(!is_stop_completion_method(
            "runtime.consumer_verification_start"
        ));
        assert!(is_running_runtime_mutation(
            "runtime.consumer_verification_settle"
        ));
        assert!(!is_sensitive_runtime_read_method(
            "runtime.consumer_verification_settle"
        ));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.consumer_verification_settle"
        ));
        assert!(!is_stop_completion_method(
            "runtime.consumer_verification_settle"
        ));
        assert!(is_sensitive_runtime_read_method(
            "runtime.consumer_verification_observe"
        ));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.consumer_verification_observe"
        ));
        assert!(!is_running_runtime_mutation(
            "runtime.consumer_verification_observe"
        ));
        assert!(!is_stop_completion_method(
            "runtime.consumer_verification_observe"
        ));
        assert!(is_sensitive_runtime_read_method(
            "runtime.consumer_verification_inputs"
        ));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.consumer_verification_inputs"
        ));
        assert!(!is_running_runtime_mutation(
            "runtime.consumer_verification_inputs"
        ));
        assert!(!is_stop_completion_method(
            "runtime.consumer_verification_inputs"
        ));
        assert!(is_sensitive_runtime_read_method(
            "runtime.scoped_child_expected_source"
        ));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.scoped_child_expected_source"
        ));
        assert!(!is_stop_completion_method(
            "runtime.scoped_child_expected_source"
        ));
        assert!(is_sensitive_runtime_read_method(
            "runtime.scoped_child_expected_isolation_class"
        ));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.scoped_child_expected_isolation_class"
        ));
        assert!(!is_stop_completion_method(
            "runtime.scoped_child_expected_isolation_class"
        ));
        assert!(is_running_runtime_mutation("runtime.scoped_child_start"));
        assert!(!is_stop_completion_method("runtime.scoped_child_start"));
        assert!(!is_running_runtime_mutation("runtime.scoped_child_resume"));
        assert!(is_stop_completion_method("runtime.scoped_child_resume"));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.scoped_child_resume"
        ));
        assert!(!is_running_runtime_mutation("runtime.scoped_child_observe"));
        assert!(is_stop_completion_method("runtime.scoped_child_observe"));
        assert!(!is_chain_read_method("runtime.scoped_child_observe"));
        // Reading an attachment is a chain read that stays open after the
        // thread ends, so a successor can read its predecessor's images, and
        // it is never a mutation.
        assert!(is_chain_read_method("runtime.read_attachment"));
        assert!(is_unrestricted_runtime_read_method(
            "runtime.read_attachment"
        ));
        assert!(!is_running_runtime_mutation("runtime.read_attachment"));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.scoped_child_observe"
        ));
        assert!(!is_running_runtime_mutation("runtime.scoped_child_abort"));
        assert!(is_stop_completion_method("runtime.scoped_child_abort"));
        assert!(!is_unrestricted_runtime_read_method(
            "runtime.scoped_child_abort"
        ));
    }

    #[test]
    fn runtime_attach_has_no_caller_selected_process_identity() {
        let request: RuntimeAttachProcessParams =
            serde_json::from_value(json!({"thread_id":"T-runtime"})).unwrap();
        assert_eq!(request.thread_id, "T-runtime");
        for injected in [
            json!({"thread_id":"T-runtime","pid":1}),
            json!({"thread_id":"T-runtime","pgid":42}),
            json!({"thread_id":"T-runtime","process_identity":{}}),
        ] {
            assert!(serde_json::from_value::<RuntimeAttachProcessParams>(injected).is_err());
        }
        let missing = require_attaching_peer(None).unwrap_err();
        assert!(format!("{missing:#}").contains("kernel-authenticated Unix peer pidfd"));
    }

    type TestProvenance = ryeos_app::execution_provenance::ExecutionProvenance;

    fn test_provenance(state: &AppState, path: &str) -> TestProvenance {
        test_provenance_with_engine(state.engine.clone(), path)
    }

    /// A live-project provenance whose request engine carries the signed
    /// kind schemas of the live bundles that supply them (core, knowledge,
    /// directive and graph), so callback capability enforcement derives each
    /// item's required capability from its kind's signed admission policy.
    fn test_provenance_with_live_kinds(path: &str) -> TestProvenance {
        test_provenance_with_engine(
            Arc::new(ryeos_engine::engine::Engine::new(
                ryeos_engine::test_support::load_live_kind_registry(),
                ryeos_engine::parsers::ParserDispatcher::new(
                    ryeos_engine::parsers::ParserRegistry::empty(),
                    Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
                ),
                Vec::new(),
            )),
            path,
        )
    }

    fn test_provenance_with_engine(
        engine: Arc<ryeos_engine::engine::Engine>,
        path: &str,
    ) -> TestProvenance {
        let project_path = std::path::PathBuf::from(path);
        let authored_project_identity = format!("test:{path}");
        let authority_id = lillux::sha256_hex(
            format!("live-project\0{authored_project_identity}\0{path}").as_bytes(),
        );
        let authority = ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
            authority_id: authority_id.clone(),
            authored_project_identity,
            canonical_root: project_path.clone(),
            live_access: ryeos_state::objects::LiveAccessAuthority {
                access: ryeos_state::objects::LiveProjectAccess::ReadWrite,
                intent: ryeos_state::objects::LiveProjectIntent::Default,
                authorized_write_namespaces: vec!["project".to_string()],
                confinement:
                    ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
            },
            environment: ryeos_state::objects::EnvironmentAuthority::ProjectOverlay {
                project_authority_id: authority_id,
                source_identity: format!("dotenv:{path}/.env"),
                include_operator_vault: true,
                recipient_principal: "operator".to_string(),
                recipient_scopes: Vec::new(),
                name_authority: ryeos_state::objects::EnvironmentNameAuthority::DeclaredRequired,
            },
            capability_ceiling: Vec::new(),
            child_policy: ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit,
            signer_project: ryeos_state::project_identity::LogicalProject::Absent(
                ryeos_state::project_identity::LogicalProjectAbsence::NotRegistered,
            ),
        };
        ryeos_app::execution_provenance::ExecutionProvenance::root_live_fs(
            ryeos_app::live_project_path::AdmittedLiveProject::for_test_named(&project_path)
                .unwrap(),
            engine,
            authority,
        )
        .expect("synthetic UDS test live authority must be valid")
    }

    fn bind_test_callback_owner(
        state: &AppState,
        mut capability: ryeos_app::callback_token::CallbackCapability,
    ) -> ryeos_app::callback_token::CallbackCapability {
        let claim = match state
            .state_store
            .get_launch_claim(&capability.thread_id)
            .expect("read test launch claim")
        {
            Some(claim) => claim,
            None => {
                let claim_id = format!("test-callback-{}", capability.thread_id);
                assert!(matches!(
                    state
                        .state_store
                        .claim_thread_launch(
                            &capability.thread_id,
                            &claim_id,
                            "test-daemon-generation",
                        )
                        .expect("claim test callback launch"),
                    ryeos_app::runtime_db::LaunchClaimOutcome::Claimed
                ));
                state
                    .state_store
                    .get_launch_claim(&capability.thread_id)
                    .expect("read claimed test launch")
                    .expect("claimed test launch exists")
            }
        };
        assert!(
            state
                .callback_tokens
                .set_launch_owner(&capability.token, claim.claimed_by.clone())
        );
        capability.launch_owner = Some(claim.claimed_by);
        capability
    }

    fn generate_test_callback(
        state: &AppState,
        thread_id: &str,
        project_path: std::path::PathBuf,
        ttl: std::time::Duration,
        effective_caps: Vec<String>,
        provenance: TestProvenance,
        root_raw_content_digest: String,
    ) -> ryeos_app::callback_token::CallbackCapability {
        bind_test_callback_owner(
            state,
            state.callback_tokens.generate(
                thread_id,
                project_path,
                ttl,
                effective_caps,
                provenance,
                root_raw_content_digest,
            ),
        )
    }

    fn generate_test_callback_with_context(
        state: &AppState,
        thread_id: &str,
        project_path: std::path::PathBuf,
        ttl: std::time::Duration,
        effective_caps: Vec<String>,
        provenance: TestProvenance,
        effective_bundle_id: Option<String>,
        item_ref: Option<String>,
        root_raw_content_digest: String,
        hard_limits: serde_json::Value,
        depth: u32,
    ) -> ryeos_app::callback_token::CallbackCapability {
        bind_test_callback_owner(
            state,
            state.callback_tokens.generate_with_context(
                thread_id,
                project_path,
                ttl,
                effective_caps,
                provenance,
                effective_bundle_id,
                item_ref,
                root_raw_content_digest.clone(),
                Some(root_raw_content_digest),
                hard_limits,
                depth,
                ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            ),
        )
    }

    /// Build a minimal AppState for UDS dispatch tests. The Store owner sits
    /// between the directory and the application so destructuring drops the
    /// application before the Store closes; it stays on the building thread.
    pub(crate) fn setup_app_state() -> (TempDir, ryeos_app::test_support::TestStateStore, AppState)
    {
        let tmpdir = TempDir::new().unwrap();
        let runtime_db_path =
            ryeos_app::test_support::TestStateStore::runtime_state_dir(tmpdir.path())
                .join("runtime.sqlite3");
        let key_path = tmpdir.path().join("identity").join("node-key.pem");
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: runtime_db_path.clone(),
            uds_path: tmpdir.path().join("test.sock"),
            app_root: tmpdir.path().to_path_buf(),
            node_signing_key_path: key_path.clone(),
            authorized_keys_dir: tmpdir.path().join("auth"),
        };

        let identity = NodeIdentity::create(&key_path).unwrap();
        identity
            .write_public_identity(&tmpdir.path().join("identity").join("public-identity.json"))
            .unwrap();

        let signer = Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
            &identity,
        ));
        let mut head_trust = ryeos_state::refs::TrustStore::new();
        head_trust.insert(
            identity.fingerprint().to_string(),
            identity.verifying_key().clone(),
        );
        let write_barrier = WriteBarrier::new();
        let store_owner = ryeos_app::test_support::TestStateStore::open_with_barrier(
            tmpdir.path(),
            signer,
            write_barrier,
            Arc::new(head_trust),
        )
        .unwrap();
        let state_store = std::sync::Arc::clone(store_owner.store());
        let engine = Arc::new(
            ryeos_engine::engine::Engine::new(
                ryeos_engine::kind_registry::KindRegistry::empty(),
                ryeos_engine::parsers::ParserDispatcher::new(
                    ryeos_engine::parsers::ParserRegistry::empty(),
                    std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
                ),
                Vec::new(),
            )
            // A registry with no records: a test key acts for its own identity.
            .with_trust_store(ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[])),
        );
        // Most rows in this minimal harness use the daemon-internal
        // `system_task` profile. Follow-reconciliation fixtures truthfully use
        // the graph bundle's `graph_run` profile without teaching the
        // production registry any hardcoded schema kinds.
        let kind_profiles = Arc::new(
            KindProfileRegistry::build(None)
                .with_test_profile(
                    "graph_run",
                    ThreadKindProfile {
                        root_executable: true,
                        supports_interrupt: false,
                        supports_continuation: true,
                        supports_operator_followup: false,
                        acts_from_item: false,
                        retirement_fence: false,
                        listing: Default::default(),
                    },
                )
                .with_test_profile(
                    "directive_run",
                    ThreadKindProfile {
                        root_executable: true,
                        supports_interrupt: true,
                        supports_continuation: true,
                        supports_operator_followup: true,
                        acts_from_item: false,
                        retirement_fence: false,
                        listing: Default::default(),
                    },
                ),
        );
        let events = Arc::new(EventStoreService::new(state_store.clone()));
        events.set_shared_replay_budget(6_291_456).unwrap();
        let event_streams = Arc::new(ThreadEventHub::new(DEFAULT_EVENT_STREAM_CAPACITY));
        let threads = Arc::new(
            ThreadLifecycleService::new_for_test_with_site_id(
                state_store.clone(),
                engine.clone(),
                kind_profiles.clone(),
                events.clone(),
                event_streams.clone(),
                "site:testhost",
            )
            .expect("valid test site identity"),
        );
        let live_input = Arc::new(ryeos_app::live_input_queue::LiveInputQueue::new());
        threads.set_live_input_queue(live_input.clone());
        let commands = Arc::new(CommandService::new(
            state_store.clone(),
            kind_profiles,
            events.clone(),
        ));

        let test_command_registry = Arc::new(
            ryeos_runtime::CommandRegistry::from_records(&[], &Default::default()).unwrap(),
        );
        let test_auth = Arc::new(ryeos_runtime::authorizer::Authorizer::new());

        let controller_lifetime = store_owner.controller_lifetime();
        let state = AppState {
            config: Arc::new(config),
            daemon_build: ryeos_app::build_info::get(),
            isolation: Arc::new(
                ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            ),
            state_store,
            engine,
            resolution_cache: std::sync::Arc::new(
                ryeos_app::resolution_cache::ResolutionCache::new(128),
            ),
            engine_cache: ryeos_app::engine_cache::EngineCache::new(
                ryeos_app::engine_cache::EngineCacheConfig::default(),
            ),
            identity: Arc::new(identity),
            threads,
            live_input,
            events,
            event_streams,
            commands,
            callback_tokens: Arc::new(CallbackCapabilityStore::new()),
            thread_auth: Arc::new(ryeos_app::callback_token::ThreadAuthStore::new()),
            controller_lifetime,
            extensions: Arc::new(ryeos_app::extension_state::ExtensionState::new()),
            write_barrier: Arc::new(WriteBarrier::new()),
            state_tasks: Default::default(),
            started_at: Instant::now(),
            started_at_iso: lillux::time::iso8601_now(),
            catalog_health: ryeos_app::state::CatalogHealth {
                status: "ok".into(),
                missing_services: vec![],
            },
            services: Arc::new(ryeos_api::build_service_registry()),
            service_descriptors: ryeos_api::handlers::ALL,
            node_config: Arc::new(ryeos_app::node_config::NodeConfigSnapshot {
                stale_bindings: Vec::new(),
                unadmitted_commands: Vec::new(),
                external_execution: Vec::new(),
                runtime_snapshot_production: Vec::new(),
                runtime_snapshot_qualification: Vec::new(),
                guest_runtime_materialization: Vec::new(),
                bundles: vec![],
                routes: vec![],
                commands: vec![],
            }),
            external_placement_backends: Arc::new(Default::default()),
            external_candidate_connectors: Arc::new(Default::default()),
            external_provider_configurations: Arc::new(Default::default()),
            external_candidate_imports: Arc::new(Default::default()),
            node_policy: Arc::new(
                ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                    ryeos_node_runtime::node_policy::default_launch_trust_record(),
                    ryeos_node_runtime::node_policy::default_authorization_record(),
                    ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                    ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
                    ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
                    ryeos_node_runtime::node_policy::shipped_candidate_integration_record(),
                    Arc::new(
                        ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(
                        ),
                    ),
                ]),
            ),
            provider_env: Arc::new(ryeos_app::vault::ProviderEnvironment::none()),
            route_handlers: Default::default(),
            vault_ceilings: std::sync::Arc::new(ryeos_app::vault::VaultCeilings::operator_only(
                "fp:test-operator",
            )),
            vault: Arc::new(ryeos_app::vault::SealedEnvelopeVault::new(
                tmpdir.path().join("vault-store.toml"),
                lillux::vault::VaultSecretKey::generate(),
            )),
            command_registry: test_command_registry,
            authorizer: test_auth,
            ignore_matcher: Arc::new(
                ryeos_app::ignore::IgnoreMatcher::from_config(&ryeos_app::ignore::IgnoreConfig {
                    patterns: Vec::new(),
                })
                .unwrap(),
            ),
            sync_include: std::sync::Arc::new(ryeos_state::project_sync::SyncInclude::for_tests()),
            vault_fingerprint: None,
            accounting: None,
            persistent_sessions: Arc::new(
                ryeos_app::persistent_session::PersistentSessionPool::new(),
            ),
            execution_resources: Arc::new(
                ryeos_app::execution_resources::ExecutionResourcePool::deny_all(),
            ),
            scoped_producer_authorities: Arc::new(Default::default()),
            scoped_producer_processes: Arc::new(Default::default()),
            qualification_workspace_custody: Arc::new(Default::default()),
        };

        (tmpdir, store_owner, state)
    }

    #[test]
    fn lifecycle_identity_uses_composed_daemon_build() {
        let (_tmp, _state_owner, mut state) = setup_app_state();
        state.daemon_build = ryeos_app::build_info::get_for_version("9.8.7");

        let response = ready_lifecycle_response(&state);

        assert_eq!(response.identity.version, "9.8.7");
        assert_eq!(state.status().unwrap().version, "9.8.7");
    }

    #[test]
    fn public_identity_advertises_composed_daemon_build() {
        on_daemon_worker_stack(public_identity_advertises_composed_daemon_build_body);
    }

    async fn public_identity_advertises_composed_daemon_build_body() {
        let (_tmp, _state_owner, mut state) = setup_app_state();
        state.daemon_build = ryeos_app::build_info::get_for_version("9.8.7");

        let response = ryeos_api::handlers::identity_public_key::handle(
            ryeos_api::handlers::identity_public_key::Request::default(),
            Arc::new(state),
        )
        .await
        .unwrap();

        assert_eq!(response["version"], "9.8.7");
    }

    /// A test key whose own identity owns the threads it requests.
    const OWNER_KEY: &str = "fp:7e577e577e577e577e577e577e577e577e577e577e577e577e577e577e577e57";

    pub(crate) fn make_create_params(thread_id: &str, chain_root_id: &str) -> ThreadCreateParams {
        let captured_history_policy = (thread_id == chain_root_id).then(|| {
            let hash = "a".repeat(64);
            ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:test/directive".to_string(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }
        });
        ThreadCreateParams {
            run_owner: Some(ryeos_app::state_store::fixture_owner()),
            thread_id: thread_id.to_string(),
            chain_root_id: chain_root_id.to_string(),
            kind: "system_task".to_string(),
            item_ref: "directive:test/directive".to_string(),
            executor_ref: "test/executor".to_string(),
            launch_mode: "wait".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: None,
            requested_by: Some("user:test".to_string()),
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy,
        }
    }

    /// Construct the authoritative root shape written for a detached follow
    /// child before its first launch. The sealed fixture is the source of truth
    /// for every identity field; mixing it with the generic system-task fixture
    /// would correctly make reconciliation refuse to relaunch the row.
    fn make_pending_follow_child_params(thread_id: &str) -> ThreadCreateParams {
        let sealed =
            ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
        ThreadCreateParams {
            run_owner: Some(ryeos_app::state_store::fixture_owner()),
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: "graph_run".to_string(),
            item_ref: sealed.item_ref().to_string(),
            executor_ref: sealed.executor_ref().to_string(),
            launch_mode: "detached".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: None,
            requested_by: Some("session:test".to_string()),
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(sealed.captured_history_policy().clone()),
        }
    }

    fn ensure_test_root(state: &AppState, thread_id: &str) {
        if state.threads.get_thread(thread_id).unwrap().is_none() {
            state
                .threads
                .create_thread_for_test(&make_create_params(thread_id, thread_id))
                .unwrap();
        }
    }

    fn create_running_test_thread(state: &AppState, thread_id: &str) {
        let mut params = make_create_params(thread_id, thread_id);
        params.requested_by = Some(granted_runner_key(state));
        state.threads.create_thread_for_test(&params).unwrap();
        state.threads.mark_running(thread_id).unwrap();
    }

    /// A key the node holds a live grant for, at scope any over every
    /// capability, so the threads it requests pass the owner's live
    /// judgement that each acting callback makes first.
    pub(crate) fn granted_runner_key(state: &AppState) -> String {
        use base64::Engine as _;
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[0x5a; 32]);
        let verifying_key = key.public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
        let grant = state
            .config
            .authorized_keys_dir
            .join(format!("{fingerprint}.toml"));
        if !grant.exists() {
            std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
            ryeos_node_runtime::identity::create_authorized_key_toml(
                &state.config.authorized_keys_dir,
                &fingerprint,
                &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
                &ryeos_node_runtime::identity::GrantContent::for_tests(
                    "runner",
                    &[
                        "ryeos.execute.tool.example-bundle/oauth/connect".to_owned(),
                        "ryeos.execute.tool.example-bundle/send".to_owned(),
                        // The step the wildcard dispatch case starts.
                        "ryeos.execute.directive.ryeos/agent/core/base".to_owned(),
                        // The fixture threads' own item.
                        "ryeos.execute.directive.test/directive".to_owned(),
                    ],
                ),
                "2026-01-01T00:00:00Z",
                &ryeos_node_runtime::identity::GrantTerms::for_tests(),
                state.identity.signing_key(),
            )
            .unwrap();
        }
        format!("fp:{fingerprint}")
    }

    fn create_running_directive_thread(state: &AppState, thread_id: &str) {
        let mut params = make_create_params(thread_id, thread_id);
        params.kind = "directive_run".to_string();
        params.requested_by = Some(OWNER_KEY.to_string());
        state.threads.create_thread_for_test(&params).unwrap();
        state.threads.mark_running(thread_id).unwrap();
    }

    /// The text of every recorded input, checking each was sent after launch.
    fn cognition_inputs(state: &AppState, thread_id: &str) -> Vec<String> {
        state
            .state_store
            .latest_thread_events(thread_id, 32)
            .unwrap()
            .into_iter()
            .filter(|event| event.event_type == "cognition_in")
            .map(|event| {
                assert_eq!(event.payload["origin"], "input");
                event.payload["parts"][0]["text"]
                    .as_str()
                    .expect("cognition_in text part")
                    .to_string()
            })
            .collect()
    }

    /// A thread opened by its launch input and then sent one input while
    /// running records `launch` and then `input`, in that order.
    #[test]
    fn a_launch_input_then_a_live_input_record_launch_then_input() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let thread_id = "T-launch-then-input";
        create_running_test_thread(&state, thread_id);
        let launch = ryeos_runtime::cognition::CognitionInput::text("launch", "opening task");
        state
            .threads
            .append_thread_events(
                thread_id,
                thread_id,
                &[ryeos_app::state_store::NewEventRecord {
                    event_type: "cognition_in".to_string(),
                    storage_class: "indexed".to_string(),
                    payload: ryeos_runtime::cognition::to_payload(&launch).unwrap(),
                }],
            )
            .unwrap()
            .expect("launch input persisted while running");
        assert!(matches!(
            state.live_input.enqueue(
                thread_id,
                ryeos_state::objects::LiveInput::new(
                    "later input",
                    ryeos_state::objects::LiveInputIntent::Steer,
                ),
            ),
            ryeos_app::live_input_queue::EnqueueOutcome::Accepted { pending: 1 }
        ));
        handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();

        let mut recorded: Vec<(i64, String, String)> = state
            .state_store
            .latest_thread_events(thread_id, 32)
            .unwrap()
            .into_iter()
            .filter(|event| event.event_type == "cognition_in")
            .map(|event| {
                (
                    event.chain_seq,
                    event.payload["origin"].as_str().unwrap().to_string(),
                    event.payload["parts"][0]["text"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                )
            })
            .collect();
        recorded.sort();
        let origins: Vec<(&str, &str)> = recorded
            .iter()
            .map(|(_, origin, text)| (origin.as_str(), text.as_str()))
            .collect();
        assert_eq!(
            origins,
            vec![("launch", "opening task"), ("input", "later input")]
        );
    }

    #[test]
    fn poll_input_persists_and_delivers_each_staged_input_exactly_once() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let thread_id = "T-poll-once";
        create_running_test_thread(&state, thread_id);
        assert!(matches!(
            state.live_input.enqueue(
                thread_id,
                ryeos_state::objects::LiveInput::new(
                    "operator once",
                    ryeos_state::objects::LiveInputIntent::Steer,
                ),
            ),
            ryeos_app::live_input_queue::EnqueueOutcome::Accepted { pending: 1 }
        ));

        let first = handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();
        let second = handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();

        assert_eq!(first["inputs"].as_array().unwrap().len(), 1);
        assert_eq!(
            first["inputs"][0]["content"].as_str(),
            Some("operator once")
        );
        assert_eq!(second, json!({"inputs": []}));
        assert_eq!(state.live_input.pending_len(thread_id), 0);
        assert_eq!(
            cognition_inputs(&state, thread_id),
            vec!["operator once".to_string()]
        );
    }

    #[test]
    fn poll_input_preserves_fifo_in_response_and_durable_braid() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let thread_id = "T-poll-fifo";
        create_running_test_thread(&state, thread_id);
        for (content, intent, pending) in [
            ("first", ryeos_state::objects::LiveInputIntent::Steer, 1),
            (
                "second",
                ryeos_state::objects::LiveInputIntent::Interrupt,
                2,
            ),
        ] {
            assert!(matches!(
                state.live_input.enqueue(
                    thread_id,
                    ryeos_state::objects::LiveInput::new(content, intent),
                ),
                ryeos_app::live_input_queue::EnqueueOutcome::Accepted {
                    pending: observed
                } if observed == pending
            ));
        }

        let response = handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();
        let contents = response["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|input| input["content"].as_str().unwrap())
            .collect::<Vec<_>>();

        assert_eq!(contents, vec!["first", "second"]);
        assert_eq!(
            cognition_inputs(&state, thread_id),
            vec!["first".to_string(), "second".to_string()]
        );
    }

    #[test]
    fn poll_input_discards_staged_input_when_thread_finalized_before_poll() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let thread_id = "T-poll-terminal";
        create_running_test_thread(&state, thread_id);
        assert!(matches!(
            state.live_input.enqueue(
                thread_id,
                ryeos_state::objects::LiveInput::new(
                    "too late",
                    ryeos_state::objects::LiveInputIntent::Steer,
                ),
            ),
            ryeos_app::live_input_queue::EnqueueOutcome::Accepted { pending: 1 }
        ));
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: thread_id.to_string(),
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result: Some(json!({"ok": true})),
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();

        let response = handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();

        assert_eq!(response, json!({"inputs": []}));
        assert!(cognition_inputs(&state, thread_id).is_empty());
        assert!(
            state
                .state_store
                .get_thread(thread_id)
                .unwrap()
                .unwrap()
                .successor_thread_id
                .is_none()
        );
    }

    #[test]
    fn project_snapshot_callback_requires_a_running_thread() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let thread_id = "T-snapshot-running-fence";
        create_running_test_thread(&state, thread_id);
        let params = json!({"thread_id": thread_id});

        enforce_runtime_callback_admission("runtime.project_snapshot", &params, &state)
            .expect("running thread admits snapshot callback");

        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: thread_id.to_string(),
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result: Some(json!({"ok": true})),
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();

        let error = enforce_runtime_callback_admission("runtime.project_snapshot", &params, &state)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("requires a running thread") && error.contains("is completed"),
            "got: {error}"
        );
    }

    #[test]
    fn missing_process_interrupt_degrades_to_steer_and_poll_folds_once() {
        on_daemon_worker_stack(
            missing_process_interrupt_degrades_to_steer_and_poll_folds_once_body,
        );
    }

    async fn missing_process_interrupt_degrades_to_steer_and_poll_folds_once_body() {
        use ryeos_app::handler_context::HandlerContext;

        let (_tmp, _state_owner, state) = setup_app_state();
        let state = Arc::new(state);
        let acting = ryeos_app::test_support_grants::register_granted_key_in_log(
            &state,
            0x42,
            &["ryeos.act.thread.interrupt".to_owned()],
        );
        let thread_id = "T-directive-missing-process";
        create_running_directive_thread(&state, thread_id);
        let request: ryeos_api::handlers::threads_input::Request = serde_json::from_value(json!({
            "input": "change course",
            "target": {"kind": "thread", "thread_id": thread_id},
            "intent": "interrupt",
        }))
        .unwrap();

        let response = ryeos_api::handlers::threads_input::handle(
            request,
            HandlerContext::new(acting, Vec::new(), true),
            state.clone(),
        )
        .await
        .unwrap();

        assert_eq!(response["delivery"], "submitted");
        assert_eq!(response["thread_id"].as_str(), Some(thread_id));
        assert_eq!(response["pending"].as_u64(), Some(1));
        assert!(
            response["notice"]
                .as_str()
                .unwrap()
                .contains("missing_pgid")
        );
        let first = handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();
        let second = handle_poll_input_judged(&json!({"thread_id": thread_id}), &state, &|_| {
            Ok(ryeos_app::queued_acts::Judgement::Delivered)
        })
        .unwrap();
        assert_eq!(first["inputs"].as_array().unwrap().len(), 1);
        assert_eq!(
            first["inputs"][0]["content"].as_str(),
            Some("change course")
        );
        assert_eq!(second, json!({"inputs": []}));
        assert_eq!(
            cognition_inputs(&state, thread_id),
            vec!["change course".to_string()]
        );
        assert!(
            state
                .state_store
                .get_thread(thread_id)
                .unwrap()
                .unwrap()
                .successor_thread_id
                .is_none()
        );
    }

    /// Runtime worker stack of a live daemon. Launch and recovery futures are
    /// built for that floor; unoptimized builds exceed the 2 MiB default of
    /// a test thread while driving them.
    const DAEMON_WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

    /// Drive one test body to completion on a current-thread runtime owned by
    /// a dedicated thread with the daemon's worker stack. The body is built
    /// on that thread, so thread-bound test owners open and close there. Its
    /// future lives on the heap, as a spawned daemon task does, rather than
    /// in the worker's stack frame.
    /// A queued act: the key, the thread's chain, and the act's chain sequence.
    fn queued_followup(state: &AppState, seed: u8, thread_id: &str) -> (String, String, i64) {
        use ryeos_app::queued_acts::{QueuedActKind, record_queued};
        let key = ryeos_app::test_support_grants::register_granted_key_in_log(
            state,
            seed,
            &["ryeos.act.thread.followup".to_owned()],
        );
        create_running_directive_thread(state, thread_id);
        let chain = state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .chain_root_id;
        let seq = record_queued(state, &chain, thread_id, &key, QueuedActKind::Followup).unwrap();
        (key, chain, seq)
    }

    fn outcomes(state: &AppState, chain: &str) -> Vec<Value> {
        let wanted = [ryeos_state::event_types::ACT_OUTCOME.to_owned()];
        state
            .state_store
            .replay_events_of_types(chain, None, None, 50, 1 << 20, Some(&wanted))
            .unwrap()
            .events
            .into_iter()
            .map(|event| event.payload)
            .collect()
    }

    #[test]
    fn a_queued_act_whose_grant_holds_is_delivered_with_one_outcome_however_often_asked() {
        use ryeos_app::queued_acts::{Judgement, deliver_queued_act};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-delivered";
        let (_key, chain, seq) = queued_followup(&state, 0x51, thread_id);
        assert_eq!(
            deliver_queued_act(&state, &chain, thread_id, seq).unwrap(),
            Judgement::Delivered
        );
        assert_eq!(
            deliver_queued_act(&state, &chain, thread_id, seq).unwrap(),
            Judgement::Delivered
        );
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["result"], "delivered");
        assert_eq!(written[0]["queued_chain_seq"], seq);
    }

    #[test]
    fn a_queued_act_whose_key_was_revoked_is_refused_with_the_checks_code_and_not_delivered() {
        use ryeos_app::queued_acts::{Judgement, deliver_queued_act};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-revoked";
        let (key, chain, seq) = queued_followup(&state, 0x52, thread_id);
        ryeos_app::test_support_grants::revoke_grant(&state, &key);
        let judged = deliver_queued_act(&state, &chain, thread_id, seq).unwrap();
        let Judgement::Refused(code) = judged else {
            panic!("a revoked key's act is refused: {judged:?}");
        };
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["result"], "refused");
        assert_eq!(written[0]["code"], code);
        // Asked again, the same refusal answers and nothing more is written.
        assert_eq!(
            deliver_queued_act(&state, &chain, thread_id, seq).unwrap(),
            Judgement::Refused(code)
        );
        assert_eq!(outcomes(&state, &chain).len(), 1);
    }

    fn queued_decline(state: &AppState, seed: u8, thread_id: &str) -> (String, String, i64) {
        use ryeos_app::queued_acts::{QueuedActKind, record_queued};
        let key = ryeos_app::test_support_grants::register_granted_key_in_log(
            state,
            seed,
            &["ryeos.act.thread.decline".to_owned()],
        );
        create_running_directive_thread(state, thread_id);
        let chain = state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .chain_root_id;
        let seq = record_queued(state, &chain, thread_id, &key, QueuedActKind::Decline).unwrap();
        (key, chain, seq)
    }

    #[test]
    fn a_queued_decline_is_judged_at_delivery_by_the_same_hook_as_a_followup() {
        use ryeos_app::queued_acts::{Judgement, deliver_queued_act};
        let (_tmp, _owner, state) = setup_app_state();
        // First boundary (the record) passed when it was queued; at the second
        // (delivery) a grant that still holds delivers it, once.
        let (_key, chain, seq) = queued_decline(&state, 0x5a, "T-decline-delivered");
        assert_eq!(
            deliver_queued_act(&state, &chain, "T-decline-delivered", seq).unwrap(),
            Judgement::Delivered
        );
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["result"], "delivered");
        // A key revoked between the record and the delivery is refused there,
        // and nothing reaches the worker.
        let (key, chain, seq) = queued_decline(&state, 0x5b, "T-decline-revoked");
        ryeos_app::test_support_grants::revoke_grant(&state, &key);
        let judged = deliver_queued_act(&state, &chain, "T-decline-revoked", seq).unwrap();
        assert!(matches!(judged, Judgement::Refused(_)), "{judged:?}");
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["result"], "refused");
    }

    #[test]
    fn a_queued_act_whose_grant_was_narrowed_since_is_refused_and_not_delivered() {
        use ryeos_app::queued_acts::{Judgement, deliver_queued_act};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-narrowed";
        let (_key, chain, seq) = queued_followup(&state, 0x55, thread_id);
        // The same key's grant is replaced by one that no longer gives the act.
        ryeos_app::test_support_grants::register_granted_key(
            &state,
            0x55,
            &["ryeos.act.thread.interrupt".to_owned()],
        );
        let judged = deliver_queued_act(&state, &chain, thread_id, seq).unwrap();
        assert!(matches!(judged, Judgement::Refused(_)), "{judged:?}");
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["result"], "refused");
    }

    #[test]
    fn a_queued_act_whose_grant_has_expired_since_is_refused_and_not_delivered() {
        use ryeos_app::queued_acts::{Judgement, deliver_queued_act};
        use ryeos_app::queued_acts::{QueuedActKind, record_queued};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-expired";
        // The grant is good when the act is queued and lapses before delivery.
        let key = ryeos_app::test_support_grants::register_expiring_granted_key_in_log(
            &state,
            0x56,
            &["ryeos.act.thread.followup".to_owned()],
            lillux::time::unix_secs_now() + 2,
        );
        create_running_directive_thread(&state, thread_id);
        let chain = state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .chain_root_id;
        let seq = record_queued(&state, &chain, thread_id, &key, QueuedActKind::Followup).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(4));
        let judged = deliver_queued_act(&state, &chain, thread_id, seq).unwrap();
        assert!(matches!(judged, Judgement::Refused(_)), "{judged:?}");
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["result"], "refused");
        assert!(written[0]["code"].is_string(), "{written:?}");
    }

    #[test]
    fn an_error_judging_a_later_input_keeps_it_staged_and_hands_on_the_earlier_delivery() {
        use ryeos_app::queued_acts::Judgement;
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-judge-error";
        for (text, seq) in [("first", 1), ("second", 2)] {
            let input = ryeos_state::objects::LiveInput::new(
                text,
                ryeos_state::objects::LiveInputIntent::Steer,
            )
            .with_queued_chain_seq(seq);
            state.live_input.enqueue(thread_id, input);
        }
        let drained = state.live_input.drain(thread_id);
        let judge = |input: &ryeos_state::objects::LiveInput| match input.queued_chain_seq {
            Some(1) => Ok(Judgement::Delivered),
            _ => Err(anyhow!("the chain could not be read")),
        };
        let delivered = judge_staged_inputs(&state, thread_id, drained, &judge).unwrap();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].queued_chain_seq, Some(1));
        state.live_input.ack_drained(thread_id, 1);
        // The second stays staged and the first is not answered again.
        let again = state.live_input.drain(thread_id);
        assert_eq!(again.len(), 1, "{again:?}");
        assert_eq!(again[0].queued_chain_seq, Some(2));
    }

    /// The refusal `record_queued` answered, as its stable code and status.
    fn refusal_of(error: anyhow::Error) -> (String, u16) {
        match error.downcast::<ryeos_app::handler_error::HandlerError>() {
            Ok(ryeos_app::handler_error::HandlerError::Structured { code, status, .. }) => {
                (code, status)
            }
            other => panic!("not a typed refusal: {other:?}"),
        }
    }

    fn queued_events(state: &AppState, chain: &str) -> usize {
        let wanted = [ryeos_state::event_types::ACT_QUEUED.to_owned()];
        state
            .state_store
            .replay_events_of_types(chain, None, None, 50, 1 << 20, Some(&wanted))
            .unwrap()
            .events
            .len()
    }

    #[test]
    fn a_valid_grant_the_log_does_not_hold_cannot_queue_an_act() {
        use ryeos_app::queued_acts::{QueuedActKind, record_queued};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-unlogged";
        // The grant file is valid and current; nothing issued it into the log.
        let key = ryeos_app::test_support_grants::register_granted_key(
            &state,
            0x57,
            &["ryeos.act.thread.followup".to_owned()],
        );
        create_running_directive_thread(&state, thread_id);
        let chain = state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .chain_root_id;
        let error = record_queued(&state, &chain, thread_id, &key, QueuedActKind::Followup)
            .expect_err("an unlogged grant must not queue an act");
        assert_eq!(
            refusal_of(error),
            ("queued_act_grant_unrecorded".to_owned(), 409)
        );
        assert_eq!(queued_events(&state, &chain), 0);
    }

    #[test]
    fn an_act_whose_key_lost_its_grant_before_the_record_is_refused_typed() {
        use ryeos_app::queued_acts::{QueuedActKind, record_queued};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-grant-lost";
        let key = queued_followup(&state, 0x59, thread_id).0;
        let chain = state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .chain_root_id;
        // The key was admitted; its grant is revoked before the act is recorded.
        ryeos_app::test_support_grants::revoke_grant(&state, &key);
        let before = queued_events(&state, &chain);
        let error = record_queued(&state, &chain, thread_id, &key, QueuedActKind::Followup)
            .expect_err("a key with no current grant must not queue an act");
        assert_eq!(refusal_of(error), ("queued_act_no_grant".to_owned(), 409));
        assert_eq!(queued_events(&state, &chain), before);
    }

    #[test]
    fn an_authority_log_that_cannot_be_read_is_unavailable_not_a_refusal_of_the_grant() {
        use ryeos_app::queued_acts::{QueuedActKind, record_queued};
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-log-unreadable";
        let key = queued_followup(&state, 0x58, thread_id).0;
        let chain = state
            .state_store
            .get_thread(thread_id)
            .unwrap()
            .unwrap()
            .chain_root_id;
        // The log's directory becomes a plain file: it cannot be read.
        let log_dir = ryeos_node_runtime::authority_log::authority_log_dir(&state.config.app_root);
        std::fs::remove_dir_all(&log_dir).unwrap();
        std::fs::write(&log_dir, b"not a directory").unwrap();
        let before = queued_events(&state, &chain);
        let error = record_queued(&state, &chain, thread_id, &key, QueuedActKind::Followup)
            .expect_err("an unreadable log must not queue an act");
        assert_eq!(refusal_of(error), ("authority_unavailable".to_owned(), 503));
        assert_eq!(queued_events(&state, &chain), before);
    }

    #[test]
    fn a_queued_act_with_no_staging_left_gets_one_queue_lost_outcome_and_is_never_delivered() {
        use ryeos_app::queued_acts::{
            ACT_QUEUE_LOST, Judgement, close_unjudged, deliver_queued_act,
        };
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-crash";
        // The node stopped after the act was queued and before its delivery:
        // a restart closes it, and a second restart closes nothing more.
        let (_key, chain, seq) = queued_followup(&state, 0x53, thread_id);
        assert_eq!(
            close_unjudged(&state.state_store, &chain, thread_id).unwrap(),
            1
        );
        assert_eq!(
            close_unjudged(&state.state_store, &chain, thread_id).unwrap(),
            0
        );
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["code"], ACT_QUEUE_LOST);
        assert_eq!(
            deliver_queued_act(&state, &chain, thread_id, seq).unwrap(),
            Judgement::Refused(ACT_QUEUE_LOST.to_owned())
        );
        assert_eq!(outcomes(&state, &chain).len(), 1);
    }

    #[test]
    fn a_thread_that_ends_with_an_act_queued_gives_it_one_queue_lost_outcome() {
        let (_tmp, _owner, state) = setup_app_state();
        let thread_id = "T-queued-thread-end";
        let (_key, chain, _seq) = queued_followup(&state, 0x54, thread_id);
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: thread_id.to_string(),
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result: Some(json!({"ok": true})),
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        let written = outcomes(&state, &chain);
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(written[0]["code"], ryeos_app::queued_acts::ACT_QUEUE_LOST);
    }

    fn on_daemon_worker_stack<F, Fut>(body: F)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()>,
    {
        let worker = std::thread::Builder::new()
            .name("daemon-worker-stack-test".to_owned())
            .stack_size(DAEMON_WORKER_STACK_BYTES)
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build test runtime")
                    .block_on(Box::pin(body()))
            })
            .expect("spawn daemon worker stack test thread");
        if let Err(panic) = worker.join() {
            std::panic::resume_unwind(panic);
        }
    }

    fn rpc(method: &str, params: serde_json::Value) -> RpcRequest {
        RpcRequest {
            request_id: 1,
            method: method.to_string(),
            params,
        }
    }

    fn rpc_ok(resp: &RpcResponse) -> &serde_json::Value {
        resp.result.as_ref().expect("expected ok result")
    }

    fn rpc_err(resp: &RpcResponse) -> &RpcError {
        resp.error.as_ref().expect("expected error")
    }

    fn bootstrap_lifecycle(tmp: &TempDir) -> ryeos_node::LifecycleResponse {
        let started_at = "2026-07-14T00:00:00Z";
        ryeos_node::LifecycleResponse::starting(
            ryeos_node::LifecycleIdentity {
                pid: 42,
                bind: "127.0.0.1:7400".into(),
                uds_path: tmp.path().join("ryeosd.sock"),
                app_root: tmp.path().to_path_buf(),
                started_at: started_at.into(),
                version: "test".into(),
                revision: None,
                build_date: None,
            },
            ryeos_node::StartupSnapshot::bootstrapping(started_at),
        )
    }

    // ── system methods ──────────────────────────────────────────────

    #[test]
    fn system_health_returns_ok() {
        on_daemon_worker_stack(system_health_returns_ok_body);
    }

    async fn system_health_returns_ok_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let resp = dispatch(rpc("system.health", json!({})), &state).await;
        assert!(resp.error.is_none());
        assert_eq!(rpc_ok(&resp)["status"], "ok");
    }

    #[test]
    fn lifecycle_status_returns_readiness() {
        on_daemon_worker_stack(lifecycle_status_returns_readiness_body);
    }

    async fn lifecycle_status_returns_readiness_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let resp = dispatch(rpc("lifecycle.status", json!({})), &state).await;
        assert!(resp.error.is_none());
        assert_eq!(rpc_ok(&resp)["status"], "running");
        assert_eq!(rpc_ok(&resp)["schema"], 1);
        assert_eq!(rpc_ok(&resp)["ready"], true);
        assert_eq!(rpc_ok(&resp)["startup"]["phase"], "ready");
        assert!(rpc_ok(&resp)["ready_at"].is_string());
    }

    #[test]
    fn dynamic_bootstrap_serves_status_and_classified_not_ready() {
        on_daemon_worker_stack(dynamic_bootstrap_serves_status_and_classified_not_ready_body);
    }

    async fn dynamic_bootstrap_serves_status_and_classified_not_ready_body() {
        let tmp = TempDir::new().unwrap();
        let state = DynamicServerState::bootstrap(bootstrap_lifecycle(&tmp)).unwrap();

        let status = routing::dispatch_dynamic(
            rpc("lifecycle.status", json!({})),
            &state,
            None,
            SocketSurface::Operator,
        )
        .await;
        assert_eq!(rpc_ok(&status)["status"], "starting");
        assert_eq!(rpc_ok(&status)["ready"], false);
        assert_eq!(rpc_ok(&status)["startup"]["sequence"], 0);

        let health = routing::dispatch_dynamic(
            rpc("system.health", json!({})),
            &state,
            None,
            SocketSurface::Operator,
        )
        .await;
        assert_eq!(rpc_err(&health).code, "node_starting");

        let runtime = routing::dispatch_dynamic(
            rpc("runtime.get_thread", json!({})),
            &state,
            None,
            SocketSurface::Operator,
        )
        .await;
        let error = rpc_err(&runtime);
        assert_eq!(error.code, "node_starting");
        assert!(error.retryable);
        assert_eq!(error.details["phase"], "bootstrapping");
        assert_eq!(error.details["sequence"], 0);

        // Application publication is a separate boundary from Ready. Once it
        // lands, token-gated recovery callbacks enter the runtime dispatcher
        // while ordinary external admission is still closed. A missing token
        // therefore fails at callback authentication, not at startup gating.
        let (_app_tmp, app_owner, app) = setup_app_state();
        let app = Arc::new(app);
        let (mut barrier, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
        barrier.arm_from_app_generation(&app).unwrap();
        state.publish_application(barrier.publication(app).unwrap());
        let health = routing::dispatch_dynamic(
            rpc("system.health", json!({})),
            &state,
            None,
            SocketSurface::Operator,
        )
        .await;
        assert_eq!(rpc_err(&health).code, "node_starting");
        let callback = routing::dispatch_dynamic(
            rpc("runtime.get_thread", json!({})),
            &state,
            None,
            SocketSurface::Operator,
        )
        .await;
        let callback_error = rpc_err(&callback);
        assert_eq!(callback_error.code, "request_failed");
        assert!(callback_error.message.contains("missing callback_token"));
        // The published application and the barrier's registered generation
        // both hold the Store. Like a daemon exit, the publication goes, the
        // barrier closes and releases its generation, and only then does the
        // sole owner close the Store into its census.
        drop(state);
        assert_eq!(barrier.close(), ryeos_executor::SelectedRootClose::Closed);
        barrier.release_closed_store_generation().unwrap();
        app_owner.close().unwrap();
    }

    #[test]
    fn identity_proof_is_locked_before_publication_and_signed_after() {
        on_daemon_worker_stack(identity_proof_is_locked_before_publication_and_signed_after_body);
    }

    async fn identity_proof_is_locked_before_publication_and_signed_after_body() {
        use ryeos_node::daemon_identity::{
            CHALLENGE_BYTES, DaemonIdentity, IdentityProofResponse, NodePublicIdentity,
            verify_identity_proof,
        };

        let client = lillux::current_process_credentials();
        let tmp = TempDir::new().unwrap();
        let state = DynamicServerState::bootstrap(bootstrap_lifecycle(&tmp)).unwrap();
        async fn call(
            state: &DynamicServerState,
            params: serde_json::Value,
            client: lillux::PeerCredentials,
        ) -> RpcResponse {
            routing::dispatch_dynamic_with_credentials(
                rpc("lifecycle.identity_proof", params),
                state,
                None,
                Some(client),
                SocketSurface::Operator,
            )
            .await
        }
        let challenge = [5u8; CHALLENGE_BYTES];
        let params =
            json!({ "challenge": ryeos_node::daemon_identity::encode_challenge(challenge) });

        // No node key yet: the answer is unsigned and says so.
        let locked = call(&state, params.clone(), client).await;
        assert_eq!(rpc_ok(&locked), &json!({ "state": "locked" }));

        // The challenge is checked before anything else, locked or not.
        for length in [31usize, 33] {
            let resp = call(&state, json!({ "challenge": ryeos_node::daemon_identity::encode_challenge(vec![5u8; length]) }), client).await;
            assert_eq!(rpc_err(&resp).code, "daemon_identity_challenge_length");
        }
        let extra = call(
            &state,
            json!({ "challenge": ryeos_node::daemon_identity::encode_challenge(challenge), "client_pid": 1 }),
            client,
        )
        .await;
        assert_eq!(rpc_err(&extra).code, "daemon_identity_params_invalid");

        // Without peer credentials nothing is signed.
        let no_credentials = routing::dispatch_dynamic_with_credentials(
            rpc("lifecycle.identity_proof", params.clone()),
            &state,
            None,
            None,
            SocketSurface::Operator,
        )
        .await;
        assert_eq!(
            rpc_err(&no_credentials).code,
            "daemon_identity_proof_unavailable"
        );

        // With the application published the node key signs.
        let (_app_tmp, app_owner, app) = setup_app_state();
        let app = Arc::new(app);
        let node = NodePublicIdentity {
            fingerprint: app.identity.fingerprint().to_owned(),
            key: app.identity.verifying_key().clone(),
        };
        let (mut barrier, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
        barrier.arm_from_app_generation(&app).unwrap();
        state.publish_application(barrier.publication(app).unwrap());
        let proven = call(&state, params, client).await;
        let response: IdentityProofResponse =
            serde_json::from_value(rpc_ok(&proven).clone()).unwrap();
        let IdentityProofResponse::Proven { proof, .. } = &response else {
            panic!("expected a signed proof, got {response:?}");
        };
        assert_eq!(proof.client_pid, client.pid);
        assert_eq!(proof.client_uid, client.uid);
        assert_eq!(proof.daemon_pid, client.pid);
        let verified = verify_identity_proof(
            response,
            &challenge,
            client.pid,
            lillux::PeerPinMechanism::PeerPidfd,
            client,
            &node,
        )
        .unwrap();
        assert!(matches!(verified, DaemonIdentity::Proven { .. }));

        drop(state);
        assert_eq!(barrier.close(), ryeos_executor::SelectedRootClose::Closed);
        barrier.release_closed_store_generation().unwrap();
        app_owner.close().unwrap();
    }

    #[test]
    fn captured_application_publication_refuses_installation_after_shutdown_close() {
        let (_tmp, _app_owner, app) = setup_app_state();
        let app = Arc::new(app);
        let (mut barrier, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
        barrier.arm_from_app_generation(&app).unwrap();
        let publication = barrier.publication(app).unwrap();

        assert_eq!(barrier.close(), ryeos_executor::SelectedRootClose::Closed);
        assert_eq!(
            publication.attachment().installation_refusal(),
            ryeos_executor::SelectedInstallationRefusal::Closed
        );
    }

    #[test]
    fn dynamic_state_refuses_ready_before_application_publication() {
        on_daemon_worker_stack(dynamic_state_refuses_ready_before_application_publication_body);
    }

    async fn dynamic_state_refuses_ready_before_application_publication_body() {
        let tmp = TempDir::new().unwrap();
        let starting = bootstrap_lifecycle(&tmp);
        let state = DynamicServerState::bootstrap(starting.clone()).unwrap();
        let ready = ryeos_node::LifecycleResponse::running(
            starting.identity,
            "2026-07-14T00:00:01Z",
            starting.startup,
        );
        let error = state.publish_lifecycle(ready).unwrap_err();
        assert!(error.to_string().contains("before application state"));
    }

    #[test]
    fn unknown_method_returns_error() {
        on_daemon_worker_stack(unknown_method_returns_error_body);
    }

    async fn unknown_method_returns_error_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let resp = dispatch(rpc("nonexistent.method", json!({})), &state).await;
        let err = rpc_err(&resp);
        assert_eq!(err.code, "unknown_method");
    }

    // ── removed methods return unknown_method ──────────────────────

    #[test]
    fn removed_methods_return_unknown() {
        on_daemon_worker_stack(removed_methods_return_unknown_body);
    }

    async fn removed_methods_return_unknown_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        for method in [
            // V5.2 removed catalog methods
            "node.status",
            "identity.public_key",
            "threads.get",
            "threads.list",
            "threads.children",
            "threads.chain",
            "threads.run_chains",
            // V5.2 cleanup: all runtime-internal bare methods removed
            "threads.create",
            "threads.mark_running",
            "threads.attach_process",
            "threads.finalize",
            "threads.request_continuation",
            "events.append",
            "events.append_batch",
            "events.replay",
            "commands.submit",
            "commands.claim",
            "commands.complete",
            "artifacts.publish",
            "threads.get_facets",
        ] {
            let resp = dispatch(rpc(method, json!({})), &state).await;
            assert_eq!(
                rpc_err(&resp).code,
                "unknown_method",
                "expected unknown_method for {method}"
            );
        }
    }

    /// Assert that only health and local lifecycle control are ungated on the
    /// bare UDS surface. Every other method must go through token-gated
    /// `runtime.*` or be unknown.
    #[test]
    fn only_health_and_lifecycle_control_are_ungated() {
        on_daemon_worker_stack(only_health_and_lifecycle_control_are_ungated_body);
    }

    async fn only_health_and_lifecycle_control_are_ungated_body() {
        let (_tmp, _state_owner, state) = setup_app_state();

        // system.health and lifecycle.status must work
        let resp = dispatch(rpc("system.health", json!({})), &state).await;
        assert!(resp.error.is_none());
        assert_eq!(rpc_ok(&resp)["status"], "ok");
        let resp = dispatch(rpc("lifecycle.status", json!({})), &state).await;
        assert!(resp.error.is_none());
        assert_eq!(rpc_ok(&resp)["status"], "running");

        // A sample of methods that MUST NOT be ungated
        for method in [
            "threads.create",
            "events.replay",
            "commands.submit",
            "artifacts.publish",
        ] {
            let resp = dispatch(rpc(method, json!({})), &state).await;
            assert_eq!(
                rpc_err(&resp).code,
                "unknown_method",
                "bare-namespace method `{method}` should not be ungated"
            );
        }
    }

    // ── thread lifecycle (runtime-internal, via runtime.*) ──────────

    #[test]
    fn runtime_finalize_requires_every_exact_wire_key() {
        let complete = json!({
            "thread_id": "T-exact",
            "status": "completed",
            "outcome_code": null,
            "result": null,
            "error": null,
            "cost": null,
            "outputs": null,
            "warnings": [],
        });
        assert!(serde_json::from_value::<RuntimeFinalizeParams>(complete.clone()).is_ok());

        for key in [
            "thread_id",
            "status",
            "outcome_code",
            "result",
            "error",
            "cost",
            "outputs",
            "warnings",
        ] {
            let mut incomplete = complete.clone();
            incomplete.as_object_mut().unwrap().remove(key);
            assert!(
                serde_json::from_value::<RuntimeFinalizeParams>(incomplete).is_err(),
                "omitting `{key}` must violate runtime.finalize_thread's exact wire"
            );
        }
    }

    #[test]
    fn runtime_only_socket_refuses_everything_but_runtime_methods() {
        on_daemon_worker_stack(runtime_only_socket_refuses_everything_but_runtime_methods_body);
    }

    async fn runtime_only_socket_refuses_everything_but_runtime_methods_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        for method in [
            "lifecycle.status",
            "lifecycle.identity_proof",
            "system.health",
            "execute",
            "threads.create",
            "nonexistent.method",
            // A near miss of the prefix is not a runtime method.
            "runtimes.get_thread",
            "xruntime.get_thread",
        ] {
            let resp = routing::dispatch_on(
                rpc(method, json!({})),
                &state,
                None,
                SocketSurface::RuntimeOnly,
            )
            .await;
            let error = rpc_err(&resp);
            assert_eq!(error.code, "unknown_method", "{method}");
            assert!(resp.result.is_none(), "{method} must disclose nothing");
        }
        // The control socket is unchanged.
        for method in ["lifecycle.status", "system.health"] {
            let resp = routing::dispatch_on(
                rpc(method, json!({})),
                &state,
                None,
                SocketSurface::Operator,
            )
            .await;
            assert!(resp.error.is_none(), "{method}: {:?}", resp.error);
        }
    }

    #[test]
    fn runtime_only_socket_serves_runtime_methods_under_a_bearer() {
        on_daemon_worker_stack(runtime_only_socket_serves_runtime_methods_under_a_bearer_body);
    }

    async fn runtime_only_socket_serves_runtime_methods_under_a_bearer_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let params = make_create_params("T-RO", "T-RO");
        state.threads.create_thread_for_test(&params).unwrap();
        let cbt = generate_test_callback(
            &state,
            "T-RO",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );

        // Without the bearer the method is routed and fails authentication.
        let unauthenticated = routing::dispatch_on(
            rpc("runtime.get_thread", json!({ "thread_id": "T-RO" })),
            &state,
            None,
            SocketSurface::RuntimeOnly,
        )
        .await;
        assert!(
            rpc_err(&unauthenticated)
                .message
                .contains("missing callback_token")
        );

        let authenticated = routing::dispatch_on(
            rpc(
                "runtime.get_thread",
                json!({ "callback_token": cbt.token, "thread_id": "T-RO" }),
            ),
            &state,
            None,
            SocketSurface::RuntimeOnly,
        )
        .await;
        assert!(
            authenticated.error.is_none(),
            "bearer-authenticated runtime call failed: {:?}",
            authenticated.error
        );
    }

    #[test]
    fn the_two_sockets_route_by_surface_over_real_listeners() {
        on_daemon_worker_stack(the_two_sockets_route_by_surface_over_real_listeners_body);
    }

    async fn call_over_socket(path: &std::path::Path, method: &str) -> serde_json::Value {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        let body = rmp_serde::to_vec_named(&json!({
            "request_id": 7, "method": method, "params": {},
        }))
        .unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&body).await.unwrap();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.unwrap();
        let mut frame = vec![0u8; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut frame).await.unwrap();
        rmp_serde::from_slice(&frame).unwrap()
    }

    async fn the_two_sockets_route_by_surface_over_real_listeners_body() {
        let tmp = TempDir::new().unwrap();
        let control = tmp.path().join("c.sock");
        let runtime = tmp.path().join("c-runtime.sock");
        let state = DynamicServerState::bootstrap(bootstrap_lifecycle(&tmp)).unwrap();
        let server = tokio::spawn(serve_dynamic_pair(
            UnixListener::bind(&control).unwrap(),
            UnixListener::bind(&runtime).unwrap(),
            state,
        ));

        // The control socket still answers the CLI's status probe.
        let status = call_over_socket(&control, "lifecycle.status").await;
        assert_eq!(status["result"]["status"], "starting");
        assert_eq!(status["result"]["ready"], false);

        // The callback-only socket discloses nothing and does not even
        // distinguish lifecycle.status from a method that never existed.
        let refused = call_over_socket(&runtime, "lifecycle.status").await;
        let unknown = call_over_socket(&runtime, "nonexistent.method").await;
        assert!(refused.get("result").is_none());
        assert_eq!(refused["error"]["code"], "unknown_method");
        assert_eq!(unknown["error"]["code"], "unknown_method");
        let health = call_over_socket(&runtime, "system.health").await;
        assert_eq!(health["error"]["code"], "unknown_method");

        // runtime.* is routed (and here, before readiness, classified).
        let routed = call_over_socket(&runtime, "runtime.get_thread").await;
        assert_eq!(routed["error"]["code"], "node_starting");

        server.abort();
    }

    #[test]
    fn runtime_finalize_thread_works() {
        on_daemon_worker_stack(runtime_finalize_thread_works_body);
    }

    async fn runtime_finalize_thread_works_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let params = make_create_params("T-1", "T-1");

        // threads.create is internal — call service directly
        state.threads.create_thread_for_test(&params).unwrap();

        let cbt = generate_test_callback(
            &state,
            "T-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );

        let resp = dispatch(
            rpc(
                "runtime.finalize_thread",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-1",
                    "status": "completed",
                    "outcome_code": "success",
                    "result": "4",
                    "error": null,
                    "cost": {"input_tokens": 10, "output_tokens": 2, "total_usd": "0.01"},
                    "outputs": null,
                    "warnings": [],
                }),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_none(), "finalize failed: {:?}", resp.error);

        // The completion's result and outcome_code must be persisted and
        // readable, not only returned live.
        let persisted = state
            .threads
            .get_thread_result("T-1")
            .unwrap()
            .expect("thread result row present after finalize");
        assert_eq!(persisted.outcome_code.as_deref(), Some("success"));
        assert_eq!(persisted.result, Some(json!("4")));
        let authority = state
            .threads
            .get_thread_terminal_authority("T-1")
            .unwrap()
            .expect("terminal authority present");
        let envelope = authority
            .managed_envelope
            .expect("managed runtime envelope persisted in signed snapshot");
        assert_eq!(envelope["result"], "4");
        assert_eq!(envelope["outputs"], Value::Null);
        assert_eq!(envelope["warnings"], json!([]));
    }

    #[test]
    fn terminal_project_generation_is_part_of_authoritative_finalize() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-project", "T-project"))
            .unwrap();
        state
            .threads
            .finalize_from_completion_with_project_snapshot(
                "T-project",
                &ryeos_engine::contracts::ExecutionCompletion {
                    launch_failure_diagnostic: None,
                    status: ryeos_engine::contracts::ThreadTerminalStatus::Completed,
                    outcome_code: Some("success".to_string()),
                    result: Some(json!({"ok": true})),
                    error: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    continuation_request: None,
                    metadata: None,
                },
                None,
                &"b".repeat(64),
            )
            .unwrap();

        assert_eq!(
            state
                .state_store
                .authoritative_result_project_snapshot("T-project")
                .unwrap()
                .as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn runtime_finalize_uses_closed_terminal_status_enum() {
        for status in ["timed_out", "running", "done"] {
            let value = json!({
                "thread_id": "T-test",
                "status": status,
                "outputs": null,
                "warnings": [],
            });
            assert!(serde_json::from_value::<RuntimeFinalizeParams>(value).is_err());
        }
    }

    #[test]
    fn runtime_finalize_requires_outputs_and_warnings() {
        let complete = json!({
            "thread_id": "T-test",
            "status": "completed",
            "outputs": null,
            "warnings": [],
        });
        let mut missing_outputs = complete.clone();
        missing_outputs
            .as_object_mut()
            .expect("runtime finalize object")
            .remove("outputs");
        let mut missing_warnings = complete;
        missing_warnings
            .as_object_mut()
            .expect("runtime finalize object")
            .remove("warnings");

        assert!(serde_json::from_value::<RuntimeFinalizeParams>(missing_outputs).is_err());
        assert!(serde_json::from_value::<RuntimeFinalizeParams>(missing_warnings).is_err());
    }

    #[test]
    fn runtime_finalize_cost_shape_is_strict() {
        for cost in [
            json!({"input_tokens": 1, "total_usd": "0.01"}),
            json!({"input_tokens": -1, "output_tokens": 2, "total_usd": "0.01"}),
            // Lossy JSON-number money is itself a shape violation.
            json!({"input_tokens": 1, "output_tokens": 2, "total_usd": 0.01}),
            // Signed money never decodes.
            json!({"input_tokens": 1, "output_tokens": 2, "total_usd": "-0.01"}),
            json!({
                "input_tokens": 1,
                "output_tokens": 2,
                "total_usd": "0.01",
                "unexpected": true,
            }),
        ] {
            let value = json!({
                "thread_id": "T-test",
                "status": "completed",
                "cost": cost,
                "outputs": null,
                "warnings": [],
            });
            assert!(serde_json::from_value::<RuntimeFinalizeParams>(value).is_err());
        }
    }

    #[test]
    fn runtime_finalize_cost_rejects_invalid_values_and_storage_overflow() {
        // Negative and non-finite money are unrepresentable in `UsdNanos`,
        // so only basis and storage-range violations remain constructible.
        let usd = |s: &str| ryeos_runtime::envelope::UsdNanos::parse_canonical(s).unwrap();
        for cost in [
            RuntimeFinalizeCost {
                input_tokens: 1,
                output_tokens: 2,
                total_usd: usd("0.01"),
                basis: Some("estimate".to_string()),
                usage_status: Default::default(),
            },
            RuntimeFinalizeCost {
                input_tokens: i64::MAX as u64 + 1,
                output_tokens: 2,
                total_usd: usd("0.01"),
                basis: None,
                usage_status: Default::default(),
            },
            RuntimeFinalizeCost {
                input_tokens: 1,
                output_tokens: i64::MAX as u64 + 1,
                total_usd: usd("0.01"),
                basis: None,
                usage_status: Default::default(),
            },
        ] {
            assert!(final_cost_from_runtime(&cost).is_err());
        }

        // Lossy JSON-number money on the finalize wire is rejected at decode.
        assert!(
            serde_json::from_value::<RuntimeFinalizeCost>(serde_json::json!({
                "input_tokens": 1,
                "output_tokens": 2,
                "total_usd": 0.01,
            }))
            .is_err()
        );
    }

    // ── runtime.spawn_follow_child: auth + admission rejections ──────────
    // These reject before any mutation; the happy path / adoption / duplicate
    // cases need a managed runtime registered in the engine (D9) and live in a
    // dedicated fixture, not this empty-engine harness.

    const FOLLOW_KEY: &str = "P/gr-1/node-a/0";

    /// Create parent thread `P` (chain root `P`), make it native-resume (the
    /// follow gate requires a checkpoint-resumable parent), and mint a callback
    /// token (with `caps`) + a thread-auth token for it.
    fn setup_follow_parent(state: &AppState, caps: Vec<String>) -> (String, String) {
        state
            .threads
            .create_thread_for_test(&make_create_params("P", "P"))
            .unwrap();
        state.threads.mark_running("P").unwrap();
        state
            .state_store
            .seed_launch_metadata(
                "P",
                &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
                    native_resume: Some(ryeos_engine::contracts::NativeResumeSpec {
                        checkpoint_interval_secs: 30,
                        max_auto_resume_attempts: 1,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        let cbt = generate_test_callback(
            state,
            "P",
            std::path::PathBuf::from("/proj"),
            std::time::Duration::from_secs(300),
            caps,
            test_provenance(state, "/proj"),
            "0".repeat(64),
        );
        let tat = state
            .thread_auth
            .mint(
                "P",
                "user:test".to_string(),
                vec!["execute".to_string()],
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();
        (cbt.token, tat.token)
    }

    fn follow_params(
        callback_token: &str,
        thread_auth_token: &str,
        child: &str,
    ) -> serde_json::Value {
        json!({
            "callback_token": callback_token,
            "thread_auth_token": thread_auth_token,
            "thread_id": "P",
            "graph_run_id": "gr-1",
            "follow_node": "node-a",
            "step_count": 0,
            "result_shape": "single",
            "children": [{
                "item_ref": child,
                "ref_bindings": {},
                "parameters": {},
            }],
            "completion": {
                "status": "continued",
                "outcome_code": "continued",
                "result": null,
                "error": null,
                "cost": null,
                "outputs": null,
                "warnings": [],
            },
        })
    }

    fn no_waiter(state: &AppState) -> bool {
        state
            .state_store
            .get_follow_waiter_by_key(FOLLOW_KEY)
            .unwrap()
            .is_none()
    }

    fn no_waiter_key(state: &AppState, key: &str) -> bool {
        state
            .state_store
            .get_follow_waiter_by_key(key)
            .unwrap()
            .is_none()
    }

    fn new_successor_record(
        thread_id: &str,
        chain_root_id: &str,
        upstream: Option<&str>,
    ) -> ryeos_app::state_store::NewThreadRecord {
        let captured_history_policy = (thread_id == chain_root_id).then(|| {
            let hash = "a".repeat(64);
            ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "graph:test/graph".to_string(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }
        });
        ryeos_app::state_store::NewThreadRecord {
            thread_id: thread_id.to_string(),
            chain_root_id: chain_root_id.to_string(),
            kind: "graph".to_string(),
            item_ref: "graph:test/graph".to_string(),
            executor_ref: "test/executor".to_string(),
            launch_mode: "detached".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: upstream.map(Into::into),
            requested_by: Some("user:test".to_string()),
            backend_kind: None,
            project_root: Some(std::path::PathBuf::from("/tmp/p")),
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::pinned(
                "local:/tmp/p".to_string(),
                Some(std::path::PathBuf::from("/tmp/p")),
                "a".repeat(64),
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
                },
                ryeos_state::objects::EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap(),
            base_project_snapshot_hash: Some("a".repeat(64)),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy,
            owner: Some(ryeos_app::state_store::fixture_owner()),
        }
    }

    /// Build a running parent "P" with a captured ResumeContext, then its REAL
    /// graph-follow-resume successor "S" (marked + upstream-linked), advanced to
    /// `running` — the shape the `AlreadyClaimed` cleanup must accept.
    fn seed_marked_follow_successor(state: &AppState) {
        use ryeos_app::launch_metadata::{ResumeContext, RuntimeLaunchMetadata};
        use ryeos_engine::contracts::{EffectivePrincipal, Principal, ProjectContext};
        let project_context = ProjectContext::LocalPath {
            path: std::path::PathBuf::from("/tmp/p"),
        };
        let project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "local:/tmp/p".to_string(),
            Some(std::path::PathBuf::from("/tmp/p")),
            "a".repeat(64),
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let sealed =
            ryeos_app::thread_lifecycle::SealedRootExecutionRequest::
                storage_test_fixture_with_project_identity(
                    project_context.clone(),
                    project_authority.clone(),
                );
        let signed_descriptor = |body: &str, seed: u8| {
            let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
            let document = lillux::signature::sign_content(body, &key, "#", None);
            let header = lillux::signature::parse_signature_line(
                document.lines().next().unwrap(),
                "#",
                None,
            )
            .unwrap();
            (document, header.content_hash, header.signer_fingerprint)
        };
        let (runtime_document, runtime_hash, runtime_signer) =
            signed_descriptor("runtime: fixture\n", 53);
        let (protocol_document, protocol_hash, protocol_signer) =
            signed_descriptor("protocol: fixture\n", 54);
        let artifact_identity =
            ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref: sealed.runtime_ref().to_string(),
                runtime_content_hash: runtime_hash,
                runtime_signer_fingerprint: runtime_signer,
                protocol_ref: "protocol:test/runtime".to_string(),
                protocol_content_hash: protocol_hash,
                protocol_signer_fingerprint: protocol_signer,
                executor_ref: sealed.executor_ref().to_string(),
                executor_content_hash: "c".repeat(64),
                executor_bundle_manifest_hash: "d".repeat(64),
                executor_bundle_signer_fingerprint: "3".repeat(64),
            };
        let execution_closure = ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch: json!({
                "runtime_data": {},
                "required_secrets": [],
                "runtime_facts": {},
                "binding_records": {},
                "execution_dependencies": {},
                "config_contributors": [],
                "financial_authority": null,
                "external_effect_authority": null,
            }),
            runtime_descriptor_document: runtime_document,
            protocol_descriptor_document: protocol_document,
            executor_blob_hash: "c".repeat(64),
        };

        let mut parent = make_create_params("P", "P");
        parent.kind = "graph_run".to_string();
        parent.item_ref = sealed.item_ref().to_string();
        parent.executor_ref = sealed.executor_ref().to_string();
        parent.launch_mode = "detached".to_string();
        parent.requested_by = Some("session:test".to_string());
        parent.project_root = Some(std::path::PathBuf::from("/tmp/p"));
        parent.base_project_snapshot_hash = Some("a".repeat(64));
        parent.project_authority = project_authority.clone();
        parent.captured_history_policy = Some(sealed.captured_history_policy().clone());
        let launch_metadata = RuntimeLaunchMetadata::default()
            .with_native_resume(ryeos_engine::contracts::NativeResumeSpec::default())
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
            .with_resume_context(ResumeContext {
                kind: "graph_run".into(),
                item_ref: sealed.item_ref().to_string(),
                ref_bindings: std::collections::BTreeMap::new(),
                product_selections: Vec::new(),
                launch_mode: "detached".into(),
                parameters: json!({}),
                project_context,
                project_authority: project_authority.clone(),
                lifecycle_authority:
                    ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
                stable_project_identity: Some(
                    ryeos_app::launch_metadata::StableProjectIdentity::from_path(
                        std::path::Path::new("/tmp/p"),
                        "site:test",
                    )
                    .unwrap(),
                ),
                local_overlay_root: None,
                original_snapshot_hash: Some("a".repeat(64)),
                original_pushed_head_ref: None,
                state_root: None,
                current_site_id: "site:test".into(),
                origin_site_id: "site:test".into(),
                requested_by: EffectivePrincipal::Local(Principal {
                    fingerprint: "session:test".into(),
                    scopes: vec![],
                }),
                execution_hints: Default::default(),
                scheduled_fire: None,
                effective_caps: vec![],
                parent_delegation_caps: None,
                thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
                workspace_input: None,
                evaluator_origin_chain: None,
                executor_ref: Some(sealed.executor_ref().to_string()),
                runtime_ref: Some(sealed.runtime_ref().to_string()),
                live_root_identity: matches!(
                    &project_authority,
                    ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
                )
                .then(|| lillux::DirectoryIdentity {
                    boot_id: None,
                    dev: 1,
                    ino: 1,
                }),
                confined_workspace: None,
            })
            .with_admitted_artifact_identity(artifact_identity)
            .with_admitted_execution_closure(execution_closure)
            .with_execution_realization_hash("e".repeat(64))
            .with_sealed_root_request(sealed.clone());
        let launch_metadata = with_retained_execution_realization(state, launch_metadata);
        state
            .threads
            .create_managed_root_for_test(&parent, &launch_metadata)
            .unwrap();
        state.threads.mark_running("P").unwrap();
        let mut successor = new_successor_record("S", "P", Some("P"));
        successor.kind = "graph_run".to_string();
        successor.item_ref = sealed.item_ref().to_string();
        successor.executor_ref = sealed.executor_ref().to_string();
        successor.requested_by = Some("session:test".to_string());
        successor.project_authority = project_authority;
        state
            .state_store
            .create_follow_resume_successor(&successor, "P", "P")
            .unwrap();
        state.threads.mark_running("S").unwrap();
    }

    /// The complete durable result of a successfully completed followed graph
    /// child. Followed children in these fixtures run the sealed fixture's
    /// graph item, so their terminal result is a GraphResult whose authored
    /// return is empty.
    fn completed_graph_child_result() -> serde_json::Value {
        let sealed =
            ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
        json!({
            "success": true,
            "graph_id": "test/storage-fixture",
            "definition_ref": sealed.item_ref(),
            "effective_definition_digest": "d".repeat(64),
            "graph_run_id": "g",
            "status": "completed",
            "steps": 1,
            "state": {"private_child_state": "never crosses to the parent"},
        })
    }

    /// [`completed_graph_child_result`] with an authored graph return.
    fn completed_graph_child_result_returning(authored: serde_json::Value) -> serde_json::Value {
        let mut result = completed_graph_child_result();
        result["result"] = authored;
        result
    }

    /// Retain, in this node's CAS, an execution realization that admits
    /// exactly `metadata`'s managed launch authority on this node's attested
    /// execution substrate, and bind `metadata` to it. Thread birth verifies
    /// the realization against the launch capsule and the node trust store.
    /// `metadata` carries a placeholder realization hash only so its
    /// provisional capsule can be built; the authority digest excludes it.
    fn with_retained_execution_realization(
        state: &AppState,
        metadata: ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    ) -> ryeos_app::launch_metadata::RuntimeLaunchMetadata {
        use ryeos_state::objects::{
            ADMITTED_EXECUTION_REALIZATION_KIND, AdmittedExecutionRealization,
            AdmittedLaunchArtifactIdentity, EXECUTION_REALIZATION_SCHEMA_VERSION,
        };
        let provisional = metadata.admitted_launch_capsule().unwrap().unwrap();
        let authority = provisional.launch_authority();
        let AdmittedLaunchArtifactIdentity::ManagedRuntime {
            runtime_ref,
            runtime_content_hash,
            runtime_signer_fingerprint: _,
            protocol_ref: _,
            protocol_content_hash: _,
            protocol_signer_fingerprint: _,
            executor_ref: _,
            executor_content_hash: _,
            executor_bundle_manifest_hash: _,
            executor_bundle_signer_fingerprint: _,
        } = &provisional.artifact_identity
        else {
            panic!("managed fixture launch has a managed artifact identity");
        };
        let substrate = ryeos_app::execution_identity_probe::boot_node_execution_identity(
            &state.state_store,
            &state.identity,
            &ryeos_app::build_info::get(),
        )
        .unwrap();
        let realization = AdmittedExecutionRealization {
            schema: EXECUTION_REALIZATION_SCHEMA_VERSION,
            kind: ADMITTED_EXECUTION_REALIZATION_KIND.into(),
            substrate_identity_hash: substrate.identity_hash.clone(),
            substrate_attestation_hash: substrate.attestation_hash.clone(),
            launch_authority_digest: authority.digest().unwrap(),
            effective_definition_digest: provisional.exact_program["effective_definition_digest"]
                .as_str()
                .unwrap()
                .into(),
            artifact_identity_digest: authority.artifact_identity_digest().unwrap(),
            execution_closure_digest: authority.execution_closure_digest().unwrap(),
            contract_ref: runtime_ref.clone(),
            contract_digest: runtime_content_hash.clone(),
            components: Vec::new(),
            properties: std::collections::BTreeMap::new(),
        };
        let hash = state
            .state_store
            .pinned_state_authority()
            .unwrap()
            .cas_store()
            .unwrap()
            .store_object(&realization.to_value().unwrap())
            .unwrap();
        metadata.with_execution_realization_hash(hash)
    }

    /// Arm a `waiting` follow waiter (key `wk`) whose child chain is `child`.
    fn arm_waiting_follow(state: &AppState, wk: &str, child: &str) {
        arm_waiting_follow_succ(state, wk, child, "S");
    }

    /// Like [`arm_waiting_follow`] but with an explicit successor id. Use this when
    /// a single test arms MORE than one waiter — `follow_waiter.parent_successor_thread_id`
    /// is UNIQUE (a successor belongs to exactly one follow), so each must differ.
    fn arm_waiting_follow_succ(state: &AppState, wk: &str, child: &str, successor: &str) {
        // Follow mutations pin the authoritative parent chain. Model the real
        // suspended-parent shape instead of relying on runtime rows without a
        // signed state head.
        ensure_test_root(state, "P");
        state
            .state_store
            .reserve_follow(&ryeos_app::runtime_db::NewFollowWaiter {
                follow_key: wk.to_string(),
                parent_thread_id: "P".to_string(),
                parent_chain_root_id: "P".to_string(),
                follow_node: "n".to_string(),
                graph_run_id: "g".to_string(),
                step_count: 0,
                frontier_id: None,
                fanout: false,
                expected_children: 1,
                child_project_authority: None,
            })
            .unwrap();
        set_test_follow_child(state, wk, child);
        state
            .state_store
            .set_follow_parent_successor(wk, successor)
            .unwrap();
        state.state_store.mark_follow_waiting(wk).unwrap();
    }

    fn set_test_follow_child(state: &AppState, follow_key: &str, child: &str) {
        let sealed =
            ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
        let item_ref = sealed.item_ref();
        let hash = ryeos_app::runtime_db::follow_child_spec_hash(
            item_ref,
            &std::collections::BTreeMap::new(),
            &Vec::new(),
            &json!(null),
            None,
        )
        .unwrap();
        state
            .state_store
            .set_follow_child(follow_key, 0, item_ref, &hash, child, child, &sealed)
            .unwrap();
    }

    /// Persist the complete pre-launch authority reconciliation requires for a
    /// fresh follow child. This deliberately mirrors the production birth
    /// boundary: resume identity, sealed request, and parent context are one
    /// coherent record and agree with the waiter slot installed above.
    fn seed_pending_follow_child_metadata(state: &AppState, child: &str) {
        use ryeos_app::launch_metadata::{
            PersistedParentExecutionContext, ResumeContext, RuntimeLaunchMetadata,
        };
        use ryeos_engine::contracts::{EffectivePrincipal, Principal, ProjectContext};

        let sealed =
            ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture();
        let signed_descriptor = |body: &str, seed: u8| {
            let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
            let document = lillux::signature::sign_content(body, &key, "#", None);
            let header = lillux::signature::parse_signature_line(
                document.lines().next().unwrap(),
                "#",
                None,
            )
            .unwrap();
            (document, header.content_hash, header.signer_fingerprint)
        };
        let (runtime_document, runtime_hash, runtime_signer) =
            signed_descriptor("runtime: fixture\n", 51);
        let (protocol_document, protocol_hash, protocol_signer) =
            signed_descriptor("protocol: fixture\n", 52);
        let mut metadata = RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
            .with_resume_context(ResumeContext {
                kind: "graph_run".to_string(),
                item_ref: sealed.item_ref().to_string(),
                ref_bindings: std::collections::BTreeMap::new(),
                product_selections: Vec::new(),
                launch_mode: "detached".to_string(),
                parameters: json!({}),
                project_context: ProjectContext::None,
                project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
                lifecycle_authority:
                    ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
                stable_project_identity: None,
                local_overlay_root: None,
                original_snapshot_hash: None,
                original_pushed_head_ref: None,
                state_root: None,
                current_site_id: "site:test".to_string(),
                origin_site_id: "site:test".to_string(),
                requested_by: EffectivePrincipal::Local(Principal {
                    fingerprint: "session:test".to_string(),
                    scopes: Vec::new(),
                }),
                execution_hints: Default::default(),
                scheduled_fire: None,
                effective_caps: Vec::new(),
                parent_delegation_caps: Some(Vec::new()),
                thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
                workspace_input: None,
                evaluator_origin_chain: None,
                executor_ref: Some(sealed.executor_ref().to_string()),
                runtime_ref: Some(sealed.runtime_ref().to_string()),
                live_root_identity: None,
                confined_workspace: None,
            })
            .with_admitted_artifact_identity(
                ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
                    runtime_ref: sealed.runtime_ref().to_string(),
                    runtime_content_hash: runtime_hash,
                    runtime_signer_fingerprint: runtime_signer,
                    protocol_ref: "protocol:test/runtime".to_string(),
                    protocol_content_hash: protocol_hash,
                    protocol_signer_fingerprint: protocol_signer,
                    executor_ref: sealed.executor_ref().to_string(),
                    executor_content_hash: "c".repeat(64),
                    executor_bundle_manifest_hash: "d".repeat(64),
                    executor_bundle_signer_fingerprint: "3".repeat(64),
                },
            )
            .with_admitted_execution_closure(
                ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                    prepared_runtime_launch: json!({
                        "runtime_data": {},
                        "required_secrets": [],
                        "runtime_facts": {},
                        "binding_records": {},
                        "execution_dependencies": {},
                        "config_contributors": [],
                        "financial_authority": null,
                        "external_effect_authority": null,
                    }),
                    runtime_descriptor_document: runtime_document,
                    protocol_descriptor_document: protocol_document,
                    executor_blob_hash: "c".repeat(64),
                },
            )
            .with_execution_realization_hash("e".repeat(64))
            .with_sealed_root_request(sealed);
        metadata.follow_parent_context = Some(PersistedParentExecutionContext {
            parent_thread_id: "P".to_string(),
            hard_limits: serde_json::Value::Null,
            depth: 0,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        });
        state
            .state_store
            .seed_launch_metadata(child, &metadata)
            .unwrap();
    }

    fn finalize_child(
        state: &AppState,
        child: &str,
        status: &str,
        result: Option<serde_json::Value>,
    ) {
        state
            .threads
            .finalize_thread(&ryeos_app::thread_lifecycle::ThreadFinalizeParams {
                thread_id: child.to_string(),
                status: status.to_string(),
                outcome_code: Some(status.to_string()),
                result,
                error: None,
                metadata: None,
                artifacts: vec![],
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
    }

    #[test]
    fn reconcile_follow_collects_ready_and_resuming_not_waiting() {
        on_daemon_worker_stack(reconcile_follow_collects_ready_and_resuming_not_waiting_body);
    }

    async fn reconcile_follow_collects_ready_and_resuming_not_waiting_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        for child in ["T-CW", "T-CR", "T-CX"] {
            state
                .threads
                .create_thread_for_test(&make_create_params(child, child))
                .unwrap();
        }
        state.threads.mark_running("T-CW").unwrap();
        // A still-waiting waiter: its child chain has not been recorded terminal, so
        // the parent resume is not yet drivable — no intent. (Distinct successors:
        // parent_successor_thread_id is UNIQUE.)
        arm_waiting_follow_succ(&state, "wk-waiting", "T-CW", "S-w");
        // A waiter whose child chain reached terminal (flipped `waiting → ready`):
        // the parent resume IS drivable — one intent.
        arm_waiting_follow_succ(&state, "wk-ready", "T-CR", "S-r");
        state
            .state_store
            .mark_follow_child_terminal(
                "T-CR",
                "T-CR",
                "completed",
                &json!({
                    "success": true,
                    "child_thread_id": "T-CR",
                    "status": "completed",
                    "result": completed_graph_child_result(),
                    "outputs": null,
                    "warnings": [],
                    "cost": null,
                }),
            )
            .unwrap();
        // A waiter whose resume was interrupted mid-flight (`resuming`) — re-driven,
        // so it too must be collected.
        arm_waiting_follow_succ(&state, "wk-resuming", "T-CX", "S-x");
        state
            .state_store
            .mark_follow_child_terminal(
                "T-CX",
                "T-CX",
                "completed",
                &json!({
                    "success": true,
                    "child_thread_id": "T-CX",
                    "status": "completed",
                    "result": completed_graph_child_result(),
                    "outputs": null,
                    "warnings": [],
                    "cost": null,
                }),
            )
            .unwrap();
        state
            .state_store
            .mark_follow_resuming("wk-resuming")
            .unwrap();

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        let resume_keys: Vec<&str> = actions
            .iter()
            .filter_map(|a| match a {
                crate::reconcile::FollowReconcileAction::Resume { follow_key } => {
                    Some(follow_key.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(
            resume_keys.contains(&"wk-ready"),
            "a ready waiter must yield a parent-resume action, got {resume_keys:?}"
        );
        assert!(
            resume_keys.contains(&"wk-resuming"),
            "a resuming waiter must yield a parent-resume action, got {resume_keys:?}"
        );
        assert!(
            !resume_keys.contains(&"wk-waiting"),
            "a still-waiting waiter (no child row) must NOT yield a resume action, got {resume_keys:?}"
        );
    }

    #[test]
    fn reconcile_follow_relaunches_pre_launch_child() {
        on_daemon_worker_stack(reconcile_follow_relaunches_pre_launch_child_body);
    }

    async fn reconcile_follow_relaunches_pre_launch_child_body() {
        // Crash in the pre-launch window: the waiter is durably `waiting` but the
        // detached child launch never ran, so the child row is still `created`.
        // reconcile_follow must collect a relaunch (reconcile() proper skips it
        // rather than finalize-failing it).
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_pending_follow_child_params("Cpre"))
            .unwrap();
        arm_waiting_follow(&state, "wk-pre", "Cpre");
        seed_pending_follow_child_metadata(&state, "Cpre");
        assert_eq!(
            state.threads.get_thread("Cpre").unwrap().unwrap().status,
            ryeos_state::objects::ThreadStatus::Created.as_str(),
            "child must be created (never launched) for this window"
        );

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        let relaunch: Vec<&str> = actions
            .iter()
            .filter_map(|a| match a {
                crate::reconcile::FollowReconcileAction::RelaunchChild { child_thread_id } => {
                    Some(child_thread_id.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            relaunch,
            vec!["Cpre"],
            "a waiting waiter with a created (never-launched) child must yield a relaunch, got {relaunch:?}"
        );
    }

    #[test]
    fn reconcile_follow_does_not_relaunch_child_with_attached_pgid() {
        on_daemon_worker_stack(reconcile_follow_does_not_relaunch_child_with_attached_pgid_body);
    }

    async fn reconcile_follow_does_not_relaunch_child_with_attached_pgid_body() {
        // A pgid attaches BEFORE the row flips created→running (launch in flight).
        // Such a child must NOT be relaunched — that would spawn a duplicate.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("Catt", "Catt"))
            .unwrap();
        state
            .threads
            .attach_process(&ryeos_app::thread_lifecycle::ThreadAttachProcessParams {
                thread_id: "Catt".to_string(),
                pid: 424242,
                pgid: 424242,
                process_identity: Some(ryeos_app::process::ExecutionProcessIdentity {
                    schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
                    process_scope: None,
                    boot_id: "test-boot".to_string(),
                    target_pid: 424242,
                    target_start_time_ticks: 10,
                    group_leader_pid: 424242,
                    group_leader_start_time_ticks: 10,
                    pid_namespace: lillux::current_pid_namespace().unwrap(),
                    resource_selections: Vec::new(),
                    resource_settlement_authority: None,
                    resource_operations: Vec::new(),
                    resource_allocation_limit: None,
                    resource_occupancy_start: None,
                    resource_occupancy_limit: None,
                    resource_cleanup_allowance_ms: None,
                }),
                metadata: None,
                launch_metadata: Default::default(),
            })
            .unwrap();
        arm_waiting_follow(&state, "wk-att", "Catt");

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                crate::reconcile::FollowReconcileAction::RelaunchChild { .. }
            )),
            "a child with an attached pgid (launch in flight) must NOT be relaunched, got {actions:?}"
        );
    }

    #[test]
    fn reconcile_follow_does_not_relaunch_running_child() {
        on_daemon_worker_stack(reconcile_follow_does_not_relaunch_running_child_body);
    }

    async fn reconcile_follow_does_not_relaunch_running_child_body() {
        // A running child is recovered by reconcile()'s native-resume path, not a
        // fresh follow relaunch.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("Crun", "Crun"))
            .unwrap();
        state.threads.mark_running("Crun").unwrap();
        arm_waiting_follow(&state, "wk-run", "Crun");

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                crate::reconcile::FollowReconcileAction::RelaunchChild { .. }
            )),
            "a running child must NOT be follow-relaunched, got {actions:?}"
        );
    }

    #[test]
    fn finalize_failed_and_kick_readies_follow_waiter() {
        on_daemon_worker_stack(finalize_failed_and_kick_readies_follow_waiter_body);
    }

    async fn finalize_failed_and_kick_readies_follow_waiter_body() {
        // Regression: BOTH launch error paths (fresh follow-child launch AND
        // native-resume relaunch) finalize a failed follow child through
        // finalize_failed_and_kick_follow. Its finalize half must flip a waiting
        // follow waiter to `ready` so the kick has something to drive — otherwise a
        // relaunch failure leaves the parent suspended until the next restart.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Cnr", "T-Cnr"))
            .unwrap();
        state.threads.mark_running("T-Cnr").unwrap();
        arm_waiting_follow(&state, "wk-nr", "T-Cnr");
        assert!(matches!(
            state
                .state_store
                .claim_thread_launch("T-Cnr", "claim-nr", "test-generation")
                .unwrap(),
            ryeos_app::runtime_db::LaunchClaimOutcome::Claimed
        ));
        let launch_owner = state
            .state_store
            .get_launch_claim("T-Cnr")
            .unwrap()
            .map(|claim| {
                lillux::canonical_json(&serde_json::to_value(claim.owner).unwrap()).unwrap()
            })
            .unwrap();

        ryeos_executor::execution::launch::finalize_failed_and_kick_follow(
            &state,
            "T-Cnr",
            "T-Cnr",
            &launch_owner,
            json!({ "error": "resume rebuild failed" }),
        )
        .unwrap();

        // The finalize half readied the waiter (synchronous; the kick is a detached
        // spawn that hasn't run yet). A hung waiter here == the bug Oracle flagged.
        assert_eq!(
            state
                .state_store
                .get_follow_waiter_by_key("wk-nr")
                .unwrap()
                .unwrap()
                .phase,
            ryeos_app::runtime_db::follow_phase::READY,
            "a failed follow-child (re)launch must ready the waiter for the parent resume"
        );
    }

    #[test]
    fn continuation_successor_budget_failure_readies_follow_waiter() {
        on_daemon_worker_stack(continuation_successor_budget_failure_readies_follow_waiter_body);
    }

    async fn continuation_successor_budget_failure_readies_follow_waiter_body() {
        // launch_successor_inner's budget-exhausted path must ready a followed
        // parent's waiter (via finalize_failed_and_kick_follow) — else a follow child
        // whose continuation successor can't relaunch strands the parent. Modeled
        // with a successor row awaited by a follow waiter; the finalize+kick code path
        // is identical whether or not it sits deeper in a chain.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Ssucc", "T-Ssucc"))
            .unwrap();
        // Exhaust the per-successor auto-launch budget.
        for _ in 0..ryeos_app::thread_lifecycle::MAX_CONTINUATION_AUTO_ATTEMPTS {
            state.state_store.bump_resume_attempts("T-Ssucc").unwrap();
        }
        // A parent follow waiter awaits this successor's chain.
        arm_waiting_follow(&state, "wk-succ", "T-Ssucc");

        use ryeos_executor::execution::launch::SuccessorLaunchOutcome;
        let reason =
            match ryeos_executor::execution::launch::launch_successor(state.clone(), "T-Ssucc")
                .await
                .unwrap()
            {
                SuccessorLaunchOutcome::Skipped(r) => r,
                SuccessorLaunchOutcome::Launched(_) => {
                    panic!("a budget-exhausted successor must not launch")
                }
            };
        assert_eq!(reason, "budget_exhausted");
        assert_eq!(
            state
                .state_store
                .get_follow_waiter_by_key("wk-succ")
                .unwrap()
                .unwrap()
                .phase,
            ryeos_app::runtime_db::follow_phase::READY,
            "a budget-exhausted continuation successor in a followed chain must ready the waiter"
        );
    }

    #[test]
    fn reconcile_follow_recovers_terminal_unrecorded_child() {
        on_daemon_worker_stack(reconcile_follow_recovers_terminal_unrecorded_child_body);
    }

    async fn reconcile_follow_recovers_terminal_unrecorded_child_body() {
        // Crash window: the child chain reached a terminal that was persisted, but
        // the waiter was never flipped (record_follow_child_terminal never ran).
        // reconcile() skips terminal threads, so reconcile_follow must recover it →
        // ready → resume, or the parent hangs forever.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Cterm", "T-Cterm"))
            .unwrap();
        state.threads.mark_running("T-Cterm").unwrap();
        // RAW state-store finalize bypasses record_follow_child_terminal, leaving the
        // waiter `waiting` — exactly the crash window.
        state
            .state_store
            .finalize_thread(
                "T-Cterm",
                &ryeos_app::state_store::FinalizeThreadRecord {
                    status: "completed".to_string(),
                    outcome_code: Some("success".to_string()),
                    result_json: Some(json!({ "answer": 42 })),
                    error_json: None,
                    artifacts: vec![],
                    final_cost: None,
                    managed_envelope: None,
                    result_project_snapshot_hash: None,
                    result_workspace_output_capture_hash: None,
                },
            )
            .unwrap();
        arm_waiting_follow(&state, "wk-term", "T-Cterm");
        assert_eq!(
            state
                .state_store
                .get_follow_waiter_by_key("wk-term")
                .unwrap()
                .unwrap()
                .phase,
            ryeos_app::runtime_db::follow_phase::WAITING,
            "precondition: waiter is still waiting (terminal not recorded)"
        );

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            actions.iter().any(|a| matches!(
                a,
                crate::reconcile::FollowReconcileAction::Resume { follow_key } if follow_key == "wk-term"
            )),
            "a terminal-but-unrecorded child must be recovered to a resume, got {actions:?}"
        );
        let waiter = state
            .state_store
            .get_follow_waiter_by_key("wk-term")
            .unwrap()
            .unwrap();
        assert_eq!(
            waiter.phase,
            ryeos_app::runtime_db::follow_phase::READY,
            "recovery must flip the waiter to ready"
        );
        // The synthesized envelope is a VISIBLE degraded FAILURE (so the parent
        // resumes into on_error, not a silent empty success), and carries the
        // persisted child status/result for diagnostics.
        let env = waiter.children[0]
            .terminal_envelope
            .as_ref()
            .expect("recovered waiter must carry a terminal envelope");
        assert_eq!(
            env["success"],
            json!(false),
            "degraded recovery is failure-shaped"
        );
        assert_eq!(env["status"], json!("failed"));
        assert_eq!(
            env["result"]["child_status"],
            json!("completed"),
            "envelope carries the persisted child status"
        );
        assert_eq!(
            env["result"]["child_result"],
            json!({ "answer": 42 }),
            "envelope carries the persisted child result"
        );
    }

    #[test]
    fn reconcile_follow_recovery_keeps_the_persisted_canonical_envelope() {
        on_daemon_worker_stack(
            reconcile_follow_recovery_keeps_the_persisted_canonical_envelope_body,
        );
    }

    async fn reconcile_follow_recovery_keeps_the_persisted_canonical_envelope_body() {
        // The child's terminal is persisted WITH its canonical envelope, and the
        // follow reconcile reaches the waiter before the finalize callback
        // records it (a crash, or the periodic pass under load). The parent must
        // get what the finalize callback would have stored: the graph's authored
        // return, not a degraded failure.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Ccanon", "T-Ccanon"))
            .unwrap();
        state.threads.mark_running("T-Ccanon").unwrap();
        let graph_result = completed_graph_child_result_returning(json!({ "verdict": "rejected" }));
        let canonical = ryeos_app::thread_lifecycle::managed_runtime_envelope(
            "T-Ccanon",
            "completed",
            Some(&graph_result),
            None,
            None,
            &Value::Null,
            &[],
        );
        state
            .state_store
            .finalize_thread(
                "T-Ccanon",
                &ryeos_app::state_store::FinalizeThreadRecord {
                    status: "completed".to_string(),
                    outcome_code: Some("success".to_string()),
                    result_json: Some(graph_result),
                    error_json: None,
                    artifacts: vec![],
                    final_cost: None,
                    managed_envelope: Some(canonical),
                    result_project_snapshot_hash: None,
                    result_workspace_output_capture_hash: None,
                },
            )
            .unwrap();
        arm_waiting_follow(&state, "wk-canon", "T-Ccanon");
        assert!(
            state
                .state_store
                .get_thread_terminal_authority("T-Ccanon")
                .unwrap()
                .unwrap()
                .managed_envelope
                .is_some(),
            "precondition: the terminal carries its canonical envelope"
        );

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            actions.iter().any(|a| matches!(
                a,
                crate::reconcile::FollowReconcileAction::Resume { follow_key } if follow_key == "wk-canon"
            )),
            "the recovered waiter must be collected for a resume, got {actions:?}"
        );
        let waiter = state
            .state_store
            .get_follow_waiter_by_key("wk-canon")
            .unwrap()
            .unwrap();
        assert_eq!(waiter.phase, ryeos_app::runtime_db::follow_phase::READY);
        let env = waiter.children[0]
            .terminal_envelope
            .as_ref()
            .expect("recovered waiter must carry a terminal envelope");
        // A waiter stores the compact form of the child's terminal (child,
        // status, the followed item's projected return, cost), never warnings or
        // outputs. The recovered envelope must be exactly that form of the
        // persisted canonical envelope, whole: what the finalize callback stores.
        let expected = ryeos_runtime::envelope::encode_follow_terminal_envelope(
            "T-Ccanon",
            ryeos_runtime::envelope::RuntimeResultStatus::Completed,
            json!({ "verdict": "rejected" }),
            None,
        )
        .unwrap();
        assert_eq!(
            env, &expected,
            "recovery did not store the persisted canonical envelope's compact form"
        );
    }

    #[test]
    fn cancelling_follow_child_resumes_parent_on_error() {
        on_daemon_worker_stack(cancelling_follow_child_resumes_parent_on_error_body);
    }

    async fn cancelling_follow_child_resumes_parent_on_error_body() {
        // Cancellation contract for a suspended follow: cancelling the CHILD flips the
        // parent's waiter to ready with a VISIBLE failure envelope, so the parent
        // resumes into on_error (not a silent success). The parent itself is
        // `continued` and not cancellable; cancelling the resume successor instead
        // abandons the resume (handled in launch_follow_resume_successor).
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Ccancel", "T-Ccancel"))
            .unwrap();
        state.threads.mark_running("T-Ccancel").unwrap();
        arm_waiting_follow(&state, "wk-cancel", "T-Ccancel");
        // What threads/cancel does to the child: finalize it `cancelled`.
        finalize_child(&state, "T-Ccancel", "cancelled", None);

        let waiter = state
            .state_store
            .get_follow_waiter_by_key("wk-cancel")
            .unwrap()
            .unwrap();
        assert_eq!(
            waiter.phase,
            ryeos_app::runtime_db::follow_phase::READY,
            "cancelling the child must ready the parent's waiter"
        );
        let env = waiter.children[0]
            .terminal_envelope
            .as_ref()
            .expect("cancelled child must store a terminal envelope");
        assert_eq!(
            env["success"],
            json!(false),
            "a cancelled child resumes the parent into on_error, not a silent success"
        );
        assert_eq!(env["status"], json!("failed"));
        assert_eq!(
            env["result"]["child_status"],
            json!("cancelled"),
            "envelope carries the cancelled child status"
        );
    }

    #[test]
    fn auxiliary_thread_terminal_in_followed_chain_does_not_ready_the_waiter() {
        on_daemon_worker_stack(
            auxiliary_thread_terminal_in_followed_chain_does_not_ready_the_waiter_body,
        );
    }

    async fn auxiliary_thread_terminal_in_followed_chain_does_not_ready_the_waiter_body() {
        // A followed child's launch pipeline runs AUXILIARY threads in the
        // child's own chain (e.g. a launch-time knowledge composition). The
        // first of those completes in milliseconds; recording it would resume
        // the parent with the auxiliary's envelope while the child is still
        // launching. Only the child itself — or a continuation successor of
        // it — settles the follow.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Cfollow", "T-Cfollow"))
            .unwrap();
        state.threads.mark_running("T-Cfollow").unwrap();
        arm_waiting_follow(&state, "wk-aux", "T-Cfollow");

        // Auxiliary run riding the child's chain: own thread id, child's chain root.
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Kaux", "T-Cfollow"))
            .unwrap();
        state.threads.mark_running("T-Kaux").unwrap();
        finalize_child(
            &state,
            "T-Kaux",
            "completed",
            Some(json!({ "positions": 1 })),
        );

        let waiter = state
            .state_store
            .get_follow_waiter_by_key("wk-aux")
            .unwrap()
            .unwrap();
        assert_eq!(
            waiter.phase,
            ryeos_app::runtime_db::follow_phase::WAITING,
            "an auxiliary thread's terminal must not ready the waiter"
        );

        // The recovery path must agree: the chain's lineage tip (the child) is
        // still running, so there is nothing to recover despite a completed
        // auxiliary thread sitting in the chain.
        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                crate::reconcile::FollowReconcileAction::Resume { follow_key } if follow_key == "wk-aux"
            )),
            "recovery must not resume off an auxiliary terminal, got {actions:?}"
        );

        // The child's own terminal still settles the follow.
        finalize_child(
            &state,
            "T-Cfollow",
            "completed",
            Some(json!({ "ok": true })),
        );
        let waiter = state
            .state_store
            .get_follow_waiter_by_key("wk-aux")
            .unwrap()
            .unwrap();
        assert_eq!(
            waiter.phase,
            ryeos_app::runtime_db::follow_phase::READY,
            "the child's own terminal readies the waiter"
        );
        assert_eq!(
            waiter.children[0].terminal_thread_id.as_deref(),
            Some("T-Cfollow"),
            "the recorded terminal is the child, not the auxiliary"
        );
    }

    #[test]
    fn reconcile_follow_converges_reserved_with_child_and_successor() {
        on_daemon_worker_stack(reconcile_follow_converges_reserved_with_child_and_successor_body);
    }

    async fn reconcile_follow_converges_reserved_with_child_and_successor_body() {
        // Partial spawn: child + successor recorded (so the parent is continued), but
        // crashed before mark_follow_waiting → stuck `reserved`. Converge to waiting;
        // the still-created child then yields a relaunch.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_pending_follow_child_params("Cres"))
            .unwrap();
        ensure_test_root(&state, "P");
        state
            .state_store
            .reserve_follow(&ryeos_app::runtime_db::NewFollowWaiter {
                follow_key: "wk-res".to_string(),
                parent_thread_id: "P".to_string(),
                parent_chain_root_id: "P".to_string(),
                follow_node: "n".to_string(),
                graph_run_id: "g".to_string(),
                step_count: 0,
                frontier_id: None,
                fanout: false,
                expected_children: 1,
                child_project_authority: None,
            })
            .unwrap();
        set_test_follow_child(&state, "wk-res", "Cres");
        seed_pending_follow_child_metadata(&state, "Cres");
        state
            .state_store
            .set_follow_parent_successor("wk-res", "S")
            .unwrap();
        assert_eq!(
            state
                .state_store
                .get_follow_waiter_by_key("wk-res")
                .unwrap()
                .unwrap()
                .phase,
            ryeos_app::runtime_db::follow_phase::RESERVED,
            "precondition: stuck reserved (mark_follow_waiting never ran)"
        );

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            actions.iter().any(|a| matches!(
                a,
                crate::reconcile::FollowReconcileAction::RelaunchChild { child_thread_id } if child_thread_id == "Cres"
            )),
            "a reserved waiter with recorded child+successor + continued parent must converge and relaunch, got {actions:?}"
        );
        assert_eq!(
            state
                .state_store
                .get_follow_waiter_by_key("wk-res")
                .unwrap()
                .unwrap()
                .phase,
            ryeos_app::runtime_db::follow_phase::WAITING,
            "convergence must mark the waiter waiting"
        );
    }

    #[test]
    fn reconcile_follow_leaves_reserved_when_parent_not_continued() {
        on_daemon_worker_stack(reconcile_follow_leaves_reserved_when_parent_not_continued_body);
    }

    async fn reconcile_follow_leaves_reserved_when_parent_not_continued_body() {
        // Reserved, child recorded, but no successor and parent not continued → the
        // parent's own native resume re-drives spawn_follow_child; leave it.
        let (_tmp, _state_owner, state) = setup_app_state();
        ensure_test_root(&state, "Pnc");
        state
            .state_store
            .reserve_follow(&ryeos_app::runtime_db::NewFollowWaiter {
                follow_key: "wk-res2".to_string(),
                parent_thread_id: "Pnc".to_string(),
                parent_chain_root_id: "Pnc".to_string(),
                follow_node: "n".to_string(),
                graph_run_id: "g".to_string(),
                step_count: 0,
                frontier_id: None,
                fanout: false,
                expected_children: 1,
                child_project_authority: None,
            })
            .unwrap();
        set_test_follow_child(&state, "wk-res2", "Cnc");

        let actions = crate::reconcile::reconcile_follow(&state).unwrap();
        assert!(
            actions.is_empty(),
            "a reserved waiter whose parent has not continued must be left for the parent resume, got {actions:?}"
        );
        assert_eq!(
            state
                .state_store
                .get_follow_waiter_by_key("wk-res2")
                .unwrap()
                .unwrap()
                .phase,
            ryeos_app::runtime_db::follow_phase::RESERVED,
            "the waiter must remain reserved"
        );
    }

    #[test]
    fn follow_resume_claim_held_by_advanced_marked_successor_clears_waiter() {
        on_daemon_worker_stack(
            follow_resume_claim_held_by_advanced_marked_successor_clears_waiter_body,
        );
    }

    async fn follow_resume_claim_held_by_advanced_marked_successor_clears_waiter_body() {
        // Blocker-1 recovery: a `resuming` waiter whose VALID follow-resume successor
        // was claimed + run by another launcher (e.g. a native-resume intent) must be
        // retired, not left `resuming` until a future restart.
        let (_tmp, _state_owner, state) = setup_app_state();
        // "S" is a real marked follow-resume successor of "P", advanced to running.
        seed_marked_follow_successor(&state);
        arm_waiting_follow(&state, "wk-held", "T-C");
        state
            .state_store
            .mark_follow_child_terminal(
                "T-C",
                "T-C",
                "completed",
                &json!({
                    "success": true,
                    "child_thread_id": "T-C",
                    "status": "completed",
                    "result": completed_graph_child_result(),
                    "outputs": null,
                    "warnings": [],
                    "cost": null,
                }),
            )
            .unwrap();
        state.state_store.mark_follow_resuming("wk-held").unwrap();
        // Someone else holds the launch claim on "S".
        assert!(matches!(
            state
                .state_store
                .claim_thread_launch("S", "other-claim", "other:test")
                .unwrap(),
            ryeos_app::runtime_db::LaunchClaimOutcome::Claimed
        ));

        use ryeos_executor::execution::launch::SuccessorLaunchOutcome;
        let reason = match ryeos_executor::execution::launch::launch_follow_resume_successor(
            state.clone(),
            "wk-held",
        )
        .await
        .unwrap()
        {
            SuccessorLaunchOutcome::Skipped(r) => r,
            SuccessorLaunchOutcome::Launched(_) => panic!("claim is held → must not launch"),
        };
        assert_eq!(reason, "already_claimed");
        assert!(
            no_waiter_key(&state, "wk-held"),
            "a VALID advanced follow successor means the resume is done — waiter cleared"
        );
    }

    #[test]
    fn follow_resume_claim_held_by_unmarked_successor_keeps_waiter() {
        on_daemon_worker_stack(follow_resume_claim_held_by_unmarked_successor_keeps_waiter_body);
    }

    async fn follow_resume_claim_held_by_unmarked_successor_keeps_waiter_body() {
        // Blocker-1 fail-closed: a `resuming` waiter pointing at a claimed row that is
        // NOT this parent's graph-follow-resume successor must NOT be cleared — the
        // AlreadyClaimed cleanup validates upstream + marker before retiring.
        let (_tmp, _state_owner, state) = setup_app_state();
        // A raw running "S" with no follow-resume marker (upstream None ≠ parent "P").
        state
            .threads
            .create_thread_for_test(&make_create_params("S", "S"))
            .unwrap();
        state.threads.mark_running("S").unwrap();
        arm_waiting_follow(&state, "wk-unmarked", "T-C");
        state
            .state_store
            .mark_follow_child_terminal(
                "T-C",
                "T-C",
                "completed",
                &json!({
                    "success": true,
                    "child_thread_id": "T-C",
                    "status": "completed",
                    "result": completed_graph_child_result(),
                    "outputs": null,
                    "warnings": [],
                    "cost": null,
                }),
            )
            .unwrap();
        state
            .state_store
            .mark_follow_resuming("wk-unmarked")
            .unwrap();
        assert!(matches!(
            state
                .state_store
                .claim_thread_launch("S", "other-claim", "other:test")
                .unwrap(),
            ryeos_app::runtime_db::LaunchClaimOutcome::Claimed
        ));

        use ryeos_executor::execution::launch::SuccessorLaunchOutcome;
        let reason = match ryeos_executor::execution::launch::launch_follow_resume_successor(
            state.clone(),
            "wk-unmarked",
        )
        .await
        .unwrap()
        {
            SuccessorLaunchOutcome::Skipped(r) => r,
            SuccessorLaunchOutcome::Launched(_) => panic!("claim is held → must not launch"),
        };
        assert_eq!(reason, "already_claimed");
        assert!(
            !no_waiter_key(&state, "wk-unmarked"),
            "claim held by an UNMARKED row must NOT clear the waiter (fail closed)"
        );
    }

    #[test]
    fn follow_resume_refuses_successor_without_marker() {
        on_daemon_worker_stack(follow_resume_refuses_successor_without_marker_body);
    }

    async fn follow_resume_refuses_successor_without_marker_body() {
        // Blocker-2 guard: a waiter pointing at a row that is NOT the parent's
        // graph-follow-resume successor must not be spliced or launched, and the
        // waiter must be left intact (suspected corruption is for inspection).
        let (_tmp, _state_owner, state) = setup_app_state();
        // "S" links upstream to the parent "P" but carries NO follow-resume edge.
        ensure_test_root(&state, "P");
        let mut params = make_create_params("S", "P");
        params.upstream_thread_id = Some("P".to_string());
        state
            .state_store
            .create_thread_for_test(&NewThreadRecord {
                thread_id: params.thread_id,
                chain_root_id: params.chain_root_id,
                kind: params.kind,
                item_ref: params.item_ref,
                executor_ref: params.executor_ref,
                launch_mode: params.launch_mode,
                current_site_id: params.current_site_id,
                origin_site_id: params.origin_site_id,
                upstream_thread_id: params.upstream_thread_id,
                requested_by: params.requested_by,
                backend_kind: None,
                project_root: params.project_root,
                project_authority: params.project_authority,
                base_project_snapshot_hash: params.base_project_snapshot_hash,
                usage_subject: params.usage_subject,
                usage_subject_asserted_by: params.usage_subject_asserted_by,
                captured_history_policy: params.captured_history_policy,
                owner: Some(ryeos_app::state_store::fixture_owner()),
            })
            .unwrap();
        arm_waiting_follow(&state, "wk-nomarker", "T-C");
        state
            .state_store
            .mark_follow_child_terminal(
                "T-C",
                "T-C",
                "completed",
                &json!({
                    "success": true,
                    "child_thread_id": "T-C",
                    "status": "completed",
                    "result": completed_graph_child_result(),
                    "outputs": null,
                    "warnings": [],
                    "cost": null,
                }),
            )
            .unwrap();

        use ryeos_executor::execution::launch::SuccessorLaunchOutcome;
        let reason = match ryeos_executor::execution::launch::launch_follow_resume_successor(
            state.clone(),
            "wk-nomarker",
        )
        .await
        .unwrap()
        {
            SuccessorLaunchOutcome::Skipped(r) => r,
            SuccessorLaunchOutcome::Launched(_) => {
                panic!("a successor without the follow-resume marker must not launch")
            }
        };
        assert_eq!(reason, "not_follow_successor");
        assert!(
            !no_waiter_key(&state, "wk-nomarker"),
            "refusal on a suspected-bad successor must NOT clear the waiter"
        );
        // "S" was never launched — still `created`.
        assert_eq!(
            state.threads.get_thread("S").unwrap().unwrap().status,
            ryeos_state::objects::ThreadStatus::Created.as_str()
        );
    }

    #[test]
    fn finalize_thread_without_envelope_degrades_follow_waiter() {
        on_daemon_worker_stack(finalize_thread_without_envelope_degrades_follow_waiter_body);
    }

    async fn finalize_thread_without_envelope_degrades_follow_waiter_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-C", "T-C"))
            .unwrap();
        state.threads.mark_running("T-C").unwrap();
        arm_waiting_follow(&state, "wk-degraded", "T-C");

        // The generic finalize path carries NO canonical envelope. A follow waiter
        // consuming it gets a visible in-band FAILURE, not a silent empty success —
        // so the parent resumes into its on_error path.
        finalize_child(&state, "T-C", "completed", Some(json!({ "answer": 42 })));

        let w = state
            .state_store
            .get_follow_waiter_by_key("wk-degraded")
            .unwrap()
            .unwrap();
        assert_eq!(w.phase, ryeos_app::runtime_db::follow_phase::READY);
        let env = w.children[0]
            .terminal_envelope
            .as_ref()
            .expect("degraded envelope stored");
        assert_eq!(env["success"], json!(false));
        assert_eq!(env["status"], json!("failed"));
        assert_eq!(
            env["result"]["code"],
            json!("degraded_follow_child_terminal_envelope")
        );
        assert_eq!(env["result"]["child_status"], json!("completed"));
    }

    #[test]
    fn finalize_with_managed_envelope_preserves_outputs_on_follow_waiter() {
        on_daemon_worker_stack(
            finalize_with_managed_envelope_preserves_outputs_on_follow_waiter_body,
        );
    }

    async fn finalize_with_managed_envelope_preserves_outputs_on_follow_waiter_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-C", "T-C"))
            .unwrap();
        state.threads.mark_running("T-C").unwrap();
        arm_waiting_follow(&state, "wk-mgd", "T-C");

        // The executor-fallback path carries the canonical envelope. The
        // followed child is a graph, so the waiter keeps only the graph's
        // authored return and the cost; child state and warnings stay on the
        // child thread.
        let graph_result =
            completed_graph_child_result_returning(json!({ "recommendations": ["x"] }));
        let envelope = json!({
            "success": true,
            "child_thread_id": "T-C",
            "status": "completed",
            "result": graph_result.clone(),
            "outputs": null,
            "warnings": ["w1"],
            "cost": { "input_tokens": 5, "output_tokens": 1, "total_usd": "0.001" },
        });
        state
            .threads
            .finalize_thread_with_managed_envelope(
                &ryeos_app::thread_lifecycle::ThreadFinalizeParams {
                    thread_id: "T-C".to_string(),
                    status: "completed".to_string(),
                    outcome_code: Some("success".to_string()),
                    result: Some(graph_result),
                    error: None,
                    metadata: None,
                    artifacts: vec![],
                    final_cost: Some(ryeos_engine::contracts::FinalCost {
                        turns: 0,
                        input_tokens: 5,
                        output_tokens: 1,
                        spend: ryeos_runtime::envelope::UsdNanos::parse_canonical("0.001").unwrap(),
                        provider: None,
                        basis: None,
                        usage_status: Default::default(),
                        metadata: None,
                    }),
                    summary_json: None,
                },
                envelope,
            )
            .unwrap();

        let w = state
            .state_store
            .get_follow_waiter_by_key("wk-mgd")
            .unwrap()
            .unwrap();
        assert_eq!(w.phase, ryeos_app::runtime_db::follow_phase::READY);
        let env = w.children[0]
            .terminal_envelope
            .as_ref()
            .expect("canonical envelope stored");
        assert_eq!(env["success"], json!(true));
        assert_eq!(env["child_thread_id"], json!("T-C"));
        assert_eq!(env["result"], json!({ "recommendations": ["x"] }));
        assert_eq!(env["cost"]["input_tokens"], json!(5));
        assert!(env.get("outputs").is_none() && env.get("warnings").is_none());
    }

    #[test]
    fn finalize_continued_does_not_flip_follow_waiter() {
        on_daemon_worker_stack(finalize_continued_does_not_flip_follow_waiter_body);
    }

    async fn finalize_continued_does_not_flip_follow_waiter_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-C", "T-C"))
            .unwrap();
        state.threads.mark_running("T-C").unwrap();
        arm_waiting_follow(&state, "wk-cont", "T-C");

        // A `continued` finalize is an intermediate link in the child's own chain,
        // not the terminal tail — the waiter stays `waiting`.
        finalize_child(&state, "T-C", "continued", None);

        let w = state
            .state_store
            .get_follow_waiter_by_key("wk-cont")
            .unwrap()
            .unwrap();
        assert_eq!(w.phase, ryeos_app::runtime_db::follow_phase::WAITING);
        assert!(w.children[0].terminal_envelope.is_none());
    }

    #[test]
    fn runtime_finalize_carries_projected_return_and_cost_to_follow_waiter() {
        on_daemon_worker_stack(
            runtime_finalize_carries_projected_return_and_cost_to_follow_waiter_body,
        );
    }

    async fn runtime_finalize_carries_projected_return_and_cost_to_follow_waiter_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-C", "T-C"))
            .unwrap();
        state.threads.mark_running("T-C").unwrap();
        arm_waiting_follow(&state, "wk-out", "T-C");

        // The child SELF-finalizes via the runtime callback wire (not the executor
        // fallback). The followed child is a graph: its complete GraphResult and
        // warnings stay on the child thread, and the waiter keeps only the
        // authored return and the cost.
        let cbt = generate_test_callback(
            &state,
            "T-C",
            std::path::PathBuf::from("/proj"),
            std::time::Duration::from_secs(300),
            vec![],
            test_provenance(&state, "/proj"),
            "0".repeat(64),
        );
        let resp = dispatch(
            rpc(
                "runtime.finalize_thread",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-C",
                    "status": "completed",
                    "outcome_code": "success",
                    "result": completed_graph_child_result_returning(
                        json!({ "recommendations": ["a", "b"] }),
                    ),
                    "error": null,
                    "outputs": null,
                    "warnings": ["w1"],
                    "cost": { "input_tokens": 10, "output_tokens": 2, "total_usd": "0.01" },
                }),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_none(), "finalize failed: {:?}", resp.error);

        // The stored follow envelope preserves the authored return and the raw
        // cost, not fabricated empty forms.
        let w = state
            .state_store
            .get_follow_waiter_by_key("wk-out")
            .unwrap()
            .unwrap();
        assert_eq!(w.phase, ryeos_app::runtime_db::follow_phase::READY);
        let env = w.children[0]
            .terminal_envelope
            .as_ref()
            .expect("canonical envelope stored");
        assert_eq!(env["success"], json!(true));
        assert_eq!(env["child_thread_id"], json!("T-C"));
        assert_eq!(env["result"], json!({ "recommendations": ["a", "b"] }));
        assert!(env.get("outputs").is_none() && env.get("warnings").is_none());
        assert_eq!(env["cost"]["input_tokens"], json!(10));
    }

    #[test]
    fn spawn_follow_child_rejects_missing_thread_auth_token() {
        on_daemon_worker_stack(spawn_follow_child_rejects_missing_thread_auth_token_body);
    }

    async fn spawn_follow_child_rejects_missing_thread_auth_token_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let (cbt, _tat) = setup_follow_parent(&state, vec!["ryeos.execute.tool.echo".into()]);
        let mut params = follow_params(&cbt, "unused", "tool:echo");
        params.as_object_mut().unwrap().remove("thread_auth_token");
        let resp = dispatch(rpc("runtime.spawn_follow_child", params), &state).await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn spawn_follow_child_rejects_invalid_thread_auth_token() {
        on_daemon_worker_stack(spawn_follow_child_rejects_invalid_thread_auth_token_body);
    }

    async fn spawn_follow_child_rejects_invalid_thread_auth_token_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let (cbt, _tat) = setup_follow_parent(&state, vec!["ryeos.execute.tool.echo".into()]);
        let resp = dispatch(
            rpc(
                "runtime.spawn_follow_child",
                follow_params(&cbt, "tat-bogus", "tool:echo"),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn spawn_follow_child_rejects_invalid_callback_token() {
        on_daemon_worker_stack(spawn_follow_child_rejects_invalid_callback_token_body);
    }

    async fn spawn_follow_child_rejects_invalid_callback_token_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let (_cbt, tat) = setup_follow_parent(&state, vec!["ryeos.execute.tool.echo".into()]);
        let resp = dispatch(
            rpc(
                "runtime.spawn_follow_child",
                follow_params("cbt-bogus", &tat, "tool:echo"),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn spawn_follow_child_rejects_chain_root_mismatch() {
        on_daemon_worker_stack(spawn_follow_child_rejects_chain_root_mismatch_body);
    }

    async fn spawn_follow_child_rejects_chain_root_mismatch_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let (cbt, tat) = setup_follow_parent(&state, vec!["ryeos.execute.tool.echo".into()]);
        // Point the cap at a chain root other than the parent row's.
        assert!(state.callback_tokens.set_chain_root(&cbt, "OTHER-CHAIN"));
        let resp = dispatch(
            rpc(
                "runtime.spawn_follow_child",
                follow_params(&cbt, &tat, "tool:echo"),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn spawn_follow_child_rejects_missing_execute_cap_without_mutation() {
        on_daemon_worker_stack(
            spawn_follow_child_rejects_missing_execute_cap_without_mutation_body,
        );
    }

    async fn spawn_follow_child_rejects_missing_execute_cap_without_mutation_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        // Parent holds an unrelated cap, not execute over `tool:echo`.
        let (cbt, tat) = setup_follow_parent(&state, vec!["ryeos.execute.tool.other".into()]);
        let resp = dispatch(
            rpc(
                "runtime.spawn_follow_child",
                follow_params(&cbt, &tat, "tool:echo"),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn spawn_follow_child_rejects_non_native_resume_parent() {
        on_daemon_worker_stack(spawn_follow_child_rejects_non_native_resume_parent_body);
    }

    async fn spawn_follow_child_rejects_non_native_resume_parent_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        // Parent has full authority but is NOT native-resume (no launch metadata
        // seeded) → refused: follow needs a checkpoint-resumable parent.
        state
            .threads
            .create_thread_for_test(&make_create_params("P", "P"))
            .unwrap();
        state.threads.mark_running("P").unwrap();
        let cbt = generate_test_callback(
            &state,
            "P",
            std::path::PathBuf::from("/proj"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.execute.tool.*".into()],
            test_provenance(&state, "/proj"),
            "0".repeat(64),
        );
        let tat = state
            .thread_auth
            .mint(
                "P",
                "user:test".to_string(),
                vec!["execute".to_string()],
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();
        let resp = dispatch(
            rpc(
                "runtime.spawn_follow_child",
                follow_params(&cbt.token, &tat.token, "tool:echo"),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn spawn_follow_child_rejects_unmanaged_child_kind() {
        on_daemon_worker_stack(spawn_follow_child_rejects_unmanaged_child_kind_body);
    }

    async fn spawn_follow_child_rejects_unmanaged_child_kind_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        // Parent HAS execute authority (wildcard), so admission passes the cap
        // gate; the empty test engine has no runtime for `tool`, so the managed-
        // runtime check rejects — and still no waiter is created.
        let (cbt, tat) = setup_follow_parent(&state, vec!["ryeos.execute.tool.*".into()]);
        let resp = dispatch(
            rpc(
                "runtime.spawn_follow_child",
                follow_params(&cbt, &tat, "tool:echo"),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
        assert!(no_waiter(&state));
    }

    #[test]
    fn finalize_publishes_terminal_event_to_live_subscriber() {
        on_daemon_worker_stack(finalize_publishes_terminal_event_to_live_subscriber_body);
    }

    async fn finalize_publishes_terminal_event_to_live_subscriber_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-pub", "T-pub"))
            .unwrap();

        // A subscriber attached before finalization must receive the
        // terminal event live, not only via event-store replay.
        let mut rx = state.event_streams.subscribe("T-pub");
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-pub".to_string(),
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result: Some(json!("4")),
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("terminal event delivered live before timeout")
            .expect("receiver did not lag/close");
        assert_eq!(event.event_type, "thread_completed");
        assert_eq!(event.thread_id, "T-pub");
        // A terminal event is a bounded lifecycle fact: live subscribers see
        // that a result exists and its digest, while the result itself stays
        // in the thread snapshot.
        assert!(event.payload.get("result").is_none());
        assert_eq!(event.payload.get("result_present"), Some(&json!(true)));
        assert!(event.payload["result_digest"].is_string());
        assert_eq!(event.payload.get("outcome_code"), Some(&json!("success")));
    }

    #[test]
    fn cancel_publishes_thread_cancelled_to_live_subscriber() {
        on_daemon_worker_stack(cancel_publishes_thread_cancelled_to_live_subscriber_body);
    }

    async fn cancel_publishes_thread_cancelled_to_live_subscriber_body() {
        // Cancellation finalizes through the same publish path; a subscriber
        // attached after prior events still receives `thread_cancelled`.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-cancel", "T-cancel"))
            .unwrap();
        state.threads.mark_running("T-cancel").unwrap();

        let mut rx = state.event_streams.subscribe("T-cancel");
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-cancel".to_string(),
                status: "cancelled".to_string(),
                outcome_code: Some("cancelled".to_string()),
                result: None,
                error: Some(serde_json::json!({ "reason": "cancelled_by_request" })),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("cancellation delivered live before timeout")
            .expect("receiver did not lag/close");
        assert_eq!(event.event_type, "thread_cancelled");
        assert_eq!(event.thread_id, "T-cancel");
    }

    #[test]
    fn append_thread_events_publishes_to_live_subscriber() {
        on_daemon_worker_stack(append_thread_events_publishes_to_live_subscriber_body);
    }

    async fn append_thread_events_publishes_to_live_subscriber_body() {
        // Seat braids append directly through the lifecycle service; a
        // `thread_events` subscriber attached before the append must receive
        // the seat event live, not only via replay.
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-seat", "T-seat"))
            .unwrap();
        state.threads.mark_running("T-seat").unwrap();

        let mut rx = state.event_streams.subscribe("T-seat");
        let persisted = state
            .threads
            .append_thread_events(
                "T-seat",
                "T-seat",
                &[ryeos_app::state_store::NewEventRecord {
                    event_type: "seat.note".to_string(),
                    storage_class: "indexed".to_string(),
                    payload: serde_json::json!({ "text": "hello" }),
                }],
            )
            .unwrap()
            .expect("append accepted on a running thread");
        assert_eq!(persisted.len(), 1);

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("seat event delivered live before timeout")
            .expect("receiver did not lag/close");
        assert_eq!(event.event_type, "seat.note");
        assert_eq!(event.thread_id, "T-seat");
    }

    #[test]
    fn runtime_finalize_missing_token_returns_error() {
        on_daemon_worker_stack(runtime_finalize_missing_token_returns_error_body);
    }

    async fn runtime_finalize_missing_token_returns_error_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-Bad", "T-Bad"))
            .unwrap();

        let resp = dispatch(
            rpc(
                "runtime.finalize_thread",
                json!({
                    "thread_id": "T-Bad",
                    "status": "completed",
                    "outcome_code": "test",
                }),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
    }

    // ── events (via runtime.* token-gated) ──────────────────────────

    #[test]
    fn runtime_finalize_revokes_callback_but_events_remain_replayable() {
        on_daemon_worker_stack(runtime_finalize_revokes_callback_but_events_remain_replayable_body);
    }

    async fn runtime_finalize_revokes_callback_but_events_remain_replayable_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-events-1");
        let cbt = generate_test_callback(
            &state,
            "T-events-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        // A runtime's replay names no byte budget and takes the shared one;
        // one that names a budget is refused.
        let live = dispatch(
            rpc(
                "runtime.replay_events",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-events-1",
                    "limit": 10,
                }),
            ),
            &state,
        )
        .await;
        assert!(
            live.error.is_none(),
            "runtime replay failed: {:?}",
            live.error
        );
        let named = dispatch(
            rpc(
                "runtime.replay_events",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-events-1",
                    "limit": 10,
                    "byte_budget": 1,
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&named)
                .message
                .contains("a runtime does not name the byte budget"),
            "{:?}",
            named.error
        );
        let finalize_resp = dispatch(
            rpc(
                "runtime.finalize_thread",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-events-1",
                    "status": "completed",
                    "outcome_code": "test",
                    "result": null,
                    "error": null,
                    "cost": null,
                    "outputs": null,
                    "warnings": [],
                }),
            ),
            &state,
        )
        .await;
        assert!(
            finalize_resp.error.is_none(),
            "finalize failed: {:?}",
            finalize_resp.error
        );

        let replay_resp = dispatch(
            rpc(
                "runtime.replay_events",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-events-1",
                    "limit": 10,
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&replay_resp)
                .message
                .contains("invalid callback capability"),
            "terminal finalization must revoke the runtime callback: {:?}",
            replay_resp.error,
        );

        let replay = state
            .events
            .replay(&EventReplayParams {
                chain_root_id: None,
                thread_id: Some("T-events-1".to_string()),
                after_chain_seq: None,
                limit: 10,
                event_types: None,
                byte_budget: state.events.shared_replay_budget().unwrap(),
            })
            .unwrap();
        let events = replay.events;
        assert!(
            events.len() >= 2,
            "expected >= 2 events, got {}",
            events.len()
        );
        let types: Vec<&str> = events
            .iter()
            .map(|event| event.event_type.as_str())
            .collect();
        assert!(types.contains(&"thread_created"));
        assert!(types.contains(&"thread_completed"));
    }

    #[test]
    fn append_event_bridges_to_event_stream_subscribers() {
        on_daemon_worker_stack(append_event_bridges_to_event_stream_subscribers_body);
    }

    async fn append_event_bridges_to_event_stream_subscribers_body() {
        // Persistence-first contract: a successful runtime.append_event
        // RPC must (a) record the event in the event store AND (b)
        // publish the same PersistedEventRecord into the per-thread
        // hub so SSE subscribers tail in real time.
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-stream-1");
        let cbt = generate_test_callback(
            &state,
            "T-stream-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        // Subscribe BEFORE the callback fires so the event lands in
        // the live broadcast.
        let mut rx = state.event_streams.subscribe("T-stream-1");

        let resp = dispatch(
            rpc(
                "runtime.append_event",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-stream-1",
                    "event": {
                        "event_type": "stream_opened",
                        "payload": {"turn": 1},
                    },
                }),
            ),
            &state,
        )
        .await;
        assert!(
            resp.error.is_none(),
            "append_event failed: {:?}",
            resp.error
        );

        let live = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("hub did not deliver event in time")
            .expect("hub channel closed");
        assert_eq!(live.event_type, "stream_opened");
        assert_eq!(live.thread_id, "T-stream-1");
        assert_eq!(live.payload, json!({"turn": 1}));
    }

    /// A running thread with a recorded stop, and a callback token of its own.
    fn stopped_thread_with_token(state: &AppState, thread_id: &str) -> String {
        create_running_test_thread(state, thread_id);
        let token = generate_test_callback(
            state,
            thread_id,
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(state, "/test"),
            "0".repeat(64),
        )
        .token;
        state
            .state_store
            .request_thread_stop(
                thread_id,
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::Explicit,
                    ryeos_app::state_store::StopRequester::Principal("fp:owner".into()),
                ),
            )
            .unwrap();
        token
    }

    fn stop_observed_append(token: &str, thread_id: &str) -> RpcRequest {
        rpc(
            "runtime.append_event",
            json!({
                "callback_token": token,
                "thread_id": thread_id,
                "event": {"event_type": "thread_stop_observed", "payload": {"via": "sigterm"}},
            }),
        )
    }

    fn thread_event_types(state: &AppState, thread_id: &str) -> Vec<String> {
        state
            .state_store
            .replay_events(thread_id, Some(thread_id), None, 256, 1024 * 1024)
            .unwrap()
            .events
            .into_iter()
            .map(|event| event.event_type)
            .collect()
    }

    #[test]
    fn a_mixed_append_after_the_fence_is_refused_whole() {
        on_daemon_worker_stack(a_mixed_append_after_the_fence_is_refused_whole_body);
    }

    async fn a_mixed_append_after_the_fence_is_refused_whole_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let token = stopped_thread_with_token(&state, "T-stop-mixed");
        let mixed = dispatch(
            rpc(
                "runtime.append_events",
                json!({
                    "callback_token": token,
                    "thread_id": "T-stop-mixed",
                    "events": [
                        {"event_type": "thread_stop_observed", "payload": {"via": "sigterm"}},
                        {"event_type": "stream_opened", "payload": {"turn": 1}},
                    ],
                }),
            ),
            &state,
        )
        .await;
        assert!(mixed.error.is_some(), "a mixed append must be refused");
        let types = thread_event_types(&state, "T-stop-mixed");
        assert!(!types.iter().any(|kind| kind == "thread_stop_observed"));
        assert!(!types.iter().any(|kind| kind == "stream_opened"));
        // The same record alone passes and is acknowledged.
        let alone = dispatch(stop_observed_append(&token, "T-stop-mixed"), &state).await;
        assert!(alone.error.is_none(), "{:?}", alone.error);
        let types = thread_event_types(&state, "T-stop-mixed");
        assert!(types.iter().any(|kind| kind == "thread_stop_observed"));
        assert!(types.iter().any(|kind| kind == "thread_stop_acknowledged"));
    }

    #[test]
    fn another_threads_token_cannot_use_the_stop_window() {
        on_daemon_worker_stack(another_threads_token_cannot_use_the_stop_window_body);
    }

    async fn another_threads_token_cannot_use_the_stop_window_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let _own = stopped_thread_with_token(&state, "T-stop-own");
        let other = stopped_thread_with_token(&state, "T-stop-other");
        let params = json!({
            "callback_token": other,
            "thread_id": "T-stop-own",
            "event": {"event_type": "thread_stop_observed", "payload": {}},
        });
        assert!(!callback_token_is_the_threads_own(
            &state,
            &params,
            "T-stop-own"
        ));
        assert!(
            enforce_runtime_callback_admission("runtime.append_event", &params, &state).is_err()
        );
        let response = dispatch(stop_observed_append(&other, "T-stop-own"), &state).await;
        assert!(response.error.is_some(), "a foreign token must be refused");
        assert!(
            !thread_event_types(&state, "T-stop-own")
                .iter()
                .any(|kind| kind == "thread_stop_observed")
        );
    }

    #[test]
    fn an_append_after_terminated_is_refused_at_uds() {
        on_daemon_worker_stack(an_append_after_terminated_is_refused_at_uds_body);
    }

    async fn an_append_after_terminated_is_refused_at_uds_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let token = stopped_thread_with_token(&state, "T-stop-ended");
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-stop-ended".to_string(),
                status: "cancelled".to_string(),
                outcome_code: Some("cancelled".to_string()),
                result: None,
                error: Some(json!({"reason": "cancelled_by_request"})),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        assert!(
            thread_event_types(&state, "T-stop-ended")
                .iter()
                .any(|kind| kind == "thread_stop_terminated")
        );
        assert!(
            !state
                .state_store
                .stop_window_is_open("T-stop-ended")
                .unwrap()
        );
        let params = json!({
            "callback_token": token,
            "thread_id": "T-stop-ended",
            "event": {"event_type": "thread_stop_observed", "payload": {}},
        });
        assert!(
            enforce_runtime_callback_admission("runtime.append_event", &params, &state).is_err()
        );
        let response = dispatch(stop_observed_append(&token, "T-stop-ended"), &state).await;
        assert!(
            response.error.is_some(),
            "an append after termination must be refused"
        );
    }

    #[test]
    fn ephemeral_append_event_bridges_without_replay_persistence() {
        on_daemon_worker_stack(ephemeral_append_event_bridges_without_replay_persistence_body);
    }

    async fn ephemeral_append_event_bridges_without_replay_persistence_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-ephemeral-1");
        let cbt = generate_test_callback(
            &state,
            "T-ephemeral-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let mut rx = state.event_streams.subscribe("T-ephemeral-1");

        let resp = dispatch(
            rpc(
                "runtime.append_event",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-ephemeral-1",
                    "event": {
                        "event_type": "cognition_out",
                        "payload": {"turn": 1, "delta": "hello"},
                    },
                }),
            ),
            &state,
        )
        .await;
        assert!(
            resp.error.is_none(),
            "append_event failed: {:?}",
            resp.error
        );

        let live = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("hub did not deliver event in time")
            .expect("hub channel closed");
        assert_eq!(live.event_type, "cognition_out");
        assert_eq!(live.storage_class, "ephemeral");
        assert_eq!(live.chain_seq, 0);
        assert_eq!(live.payload, json!({"turn": 1, "delta": "hello"}));

        let replay = state
            .events
            .replay(&EventReplayParams {
                chain_root_id: None,
                thread_id: Some("T-ephemeral-1".to_string()),
                after_chain_seq: None,
                limit: 100,
                event_types: None,
                byte_budget: state.events.shared_replay_budget().unwrap(),
            })
            .unwrap();
        assert!(
            !replay
                .events
                .iter()
                .any(|event| event.event_type == "cognition_out")
        );
    }

    #[test]
    fn journal_only_observation_is_stored_but_not_projected() {
        on_daemon_worker_stack(journal_only_observation_is_stored_but_not_projected_body);
    }

    async fn journal_only_observation_is_stored_but_not_projected_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-journal-1");
        let cbt = generate_test_callback(
            &state,
            "T-journal-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let mut rx = state.event_streams.subscribe("T-journal-1");

        let resp = dispatch(
            rpc(
                "runtime.append_event",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-journal-1",
                    // The runtime names no class: the node's event_storage
                    // policy stores observations journal-only.
                    "event": {
                        "event_type": "observation",
                        "payload": {"kind": "test.observation", "value": 1},
                    },
                }),
            ),
            &state,
        )
        .await;
        assert!(
            resp.error.is_none(),
            "append_event failed: {:?}",
            resp.error
        );
        // Stored in CAS: the record carries its signed event hash and a real
        // chain position.
        let persisted = rpc_ok(&resp);
        assert_eq!(persisted["storage_class"], "journal_only");
        assert!(persisted["event_hash"].is_string(), "{persisted}");
        assert!(persisted["chain_seq"].as_i64().unwrap() > 0, "{persisted}");

        let live = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("hub did not deliver event in time")
            .expect("hub channel closed");
        assert_eq!(live.event_type, "observation");
        assert!(live.chain_seq > 0);

        // Not indexed: the SQL projection replay does not carry it.
        let replay = state
            .events
            .replay(&EventReplayParams {
                chain_root_id: None,
                thread_id: Some("T-journal-1".to_string()),
                after_chain_seq: None,
                limit: 100,
                event_types: None,
                byte_budget: state.events.shared_replay_budget().unwrap(),
            })
            .unwrap();
        assert!(
            !replay
                .events
                .iter()
                .any(|event| event.event_type == "observation")
        );
    }

    #[test]
    fn floor_event_is_stored_indexed() {
        on_daemon_worker_stack(floor_event_is_stored_indexed_body);
    }

    async fn floor_event_is_stored_indexed_body() {
        // The daemon stores under the node's event_storage policy, whose floor
        // keeps every non-progressive event indexed.
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-floor-1");
        let cbt = generate_test_callback(
            &state,
            "T-floor-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let resp = dispatch(
            rpc(
                "runtime.append_event",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-floor-1",
                    "event": {
                        "event_type": "stream_closed",
                        "payload": {},
                    },
                }),
            ),
            &state,
        )
        .await;
        assert!(
            resp.error.is_none(),
            "append_event failed: {:?}",
            resp.error
        );
        let persisted = rpc_ok(&resp);
        assert_eq!(persisted["storage_class"], "indexed");

        let replay = state
            .events
            .replay(&EventReplayParams {
                chain_root_id: None,
                thread_id: Some("T-floor-1".to_string()),
                after_chain_seq: None,
                limit: 100,
                event_types: None,
                byte_budget: state.events.shared_replay_budget().unwrap(),
            })
            .unwrap();
        assert!(
            replay
                .events
                .iter()
                .any(|event| event.event_type == "stream_closed")
        );
    }

    #[test]
    fn an_event_carrying_a_storage_class_is_refused() {
        on_daemon_worker_stack(an_event_carrying_a_storage_class_is_refused_body);
    }

    async fn an_event_carrying_a_storage_class_is_refused_body() {
        // The wire carries no storage class; a runtime that still sends one is
        // refused, never silently ignored.
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-claim-bad");
        let cbt = generate_test_callback(
            &state,
            "T-claim-bad",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let resp = dispatch(
            rpc(
                "runtime.append_event",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-claim-bad",
                    "event": {
                        "event_type": "observation",
                        "storage_class": "ephemeral",
                        "payload": {},
                    },
                }),
            ),
            &state,
        )
        .await;

        let err = rpc_err(&resp);
        assert!(
            err.message.contains("unknown field `storage_class`"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn append_events_batch_bridges_in_persisted_order() {
        on_daemon_worker_stack(append_events_batch_bridges_in_persisted_order_body);
    }

    async fn append_events_batch_bridges_in_persisted_order_body() {
        // Bulk callback: each event lands in the broadcast in
        // persisted (chain_seq) order so SSE consumers reconstruct
        // the runtime's emission sequence verbatim.
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-stream-2");
        let cbt = generate_test_callback(
            &state,
            "T-stream-2",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let mut rx = state.event_streams.subscribe("T-stream-2");

        let resp = dispatch(rpc("runtime.append_events", json!({
                "callback_token": cbt.token,
                "thread_id": "T-stream-2",
                "events": [
                    {"event_type": "tool_call_start",  "payload": {"i": 1, "operation_id": "a".repeat(64)}},
                    {"event_type": "tool_call_result", "payload": {"i": 2, "operation_id": "a".repeat(64)}},
                    {"event_type": "stream_closed",    "payload": {"i": 3}},
                ],
            })),
            &state,
        ).await;
        assert!(
            resp.error.is_none(),
            "append_events failed: {:?}",
            resp.error
        );

        let mut last_seq = 0;
        for expected_type in ["tool_call_start", "tool_call_result", "stream_closed"] {
            let live = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                .await
                .expect("hub did not deliver event in time")
                .expect("hub channel closed");
            assert_eq!(live.event_type, expected_type);
            assert!(live.chain_seq > last_seq, "chain_seq must be monotonic");
            last_seq = live.chain_seq;
        }
    }

    /// Appends one `tool_call_result` that names a stored image on `thread_id`
    /// and returns the attachment hash.
    async fn append_named_image(state: &AppState, thread_id: &str, bytes: &[u8]) -> String {
        use base64::Engine as _;
        let upload =
            ryeos_runtime::callback::EventAttachment::new("image/png", bytes.to_vec()).unwrap();
        let hash = upload.object_hash().to_owned();
        let cbt = generate_test_callback(
            state,
            thread_id,
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(state, "/test"),
            "0".repeat(64),
        );
        let payload = json!({
            "operation_id": "a".repeat(64),
            "call_id": "c1",
            "tool": "tool:t",
            "status": "ok",
            "parts": [
                {"type": "text", "text": "shot"},
                {"type": "image", "media_type": "image/png", "attachment": hash,
                 "byte_length": bytes.len(), "width": 1, "height": 1}
            ],
            "guard": {"result_size_bytes": 4, "truncated": false},
            "attachment_refs": [hash],
        });
        let resp = dispatch(
            rpc(
                "runtime.append_events",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": thread_id,
                    "events": [{"event_type": "tool_call_result", "payload": payload}],
                    "attachments": [{
                        "media_type": "image/png",
                        "bytes_b64": base64::engine::general_purpose::STANDARD.encode(bytes),
                    }],
                }),
            ),
            state,
        )
        .await;
        assert!(resp.error.is_none(), "append failed: {:?}", resp.error);
        hash
    }

    #[test]
    fn read_attachment_serves_only_the_callers_chain_and_only_named_hashes() {
        on_daemon_worker_stack(read_attachment_serves_only_the_callers_chain_body);
    }

    async fn read_attachment_serves_only_the_callers_chain_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-att-a");
        create_running_test_thread(&state, "T-att-b");
        let own = append_named_image(&state, "T-att-a", b"own pixels").await;
        let other = append_named_image(&state, "T-att-b", b"other pixels").await;
        let cbt = generate_test_callback(
            &state,
            "T-att-a",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let read = |thread: &str, attachment: &str| {
            rpc(
                "runtime.read_attachment",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": thread,
                    "attachment": attachment,
                }),
            )
        };
        // A hash the chain names is served.
        let ok = dispatch(read("T-att-a", &own), &state).await;
        assert_eq!(rpc_ok(&ok)["media_type"], "image/png");
        assert_eq!(rpc_ok(&ok)["byte_length"], 10);
        // Another chain's thread is out of reach, even for a hash that chain
        // names.
        let across = dispatch(read("T-att-b", &other), &state).await;
        assert!(
            rpc_err(&across).message.contains("outside its chain"),
            "{:?}",
            across.error
        );
        // A hash that is stored, but that no event of the caller's chain
        // names, is refused.
        let unnamed = dispatch(read("T-att-a", &other), &state).await;
        assert!(
            rpc_err(&unnamed).message.contains("not named by any event"),
            "{:?}",
            unnamed.error
        );
        // A request that also claims a chain root is refused outright.
        let claimed = dispatch(
            rpc(
                "runtime.read_attachment",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-att-b",
                    "chain_root_id": "T-att-a",
                    "attachment": other,
                }),
            ),
            &state,
        )
        .await;
        assert!(claimed.error.is_some());
    }

    #[test]
    fn runtime_events_replay_missing_token_returns_error() {
        on_daemon_worker_stack(runtime_events_replay_missing_token_returns_error_body);
    }

    async fn runtime_events_replay_missing_token_returns_error_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let resp = dispatch(
            rpc(
                "runtime.replay_events",
                json!({
                    "thread_id": "NONEXISTENT",
                }),
            ),
            &state,
        )
        .await;
        assert!(resp.error.is_some());
    }

    #[test]
    fn runtime_bundle_events_use_callback_bundle_identity_and_caps() {
        on_daemon_worker_stack(runtime_bundle_events_use_callback_bundle_identity_and_caps_body);
    }

    async fn runtime_bundle_events_use_callback_bundle_identity_and_caps_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("models")).unwrap();
        std::fs::write(
            project.path().join("models/checkpoint.bin"),
            b"learner-checkpoint",
        )
        .unwrap();
        // A bundle event belongs to the identity the run belongs to, so the
        // thread is started by a key the node has an owner for.
        let mut params = make_create_params("T-bundle-1", "T-bundle-1");
        let runner = granted_runner_key(&state);
        params.requested_by = Some(runner.clone());
        state.threads.create_thread_for_test(&params).unwrap();
        state.threads.mark_running("T-bundle-1").unwrap();
        let cbt = generate_test_callback_with_context(
            &state,
            "T-bundle-1",
            project.path().to_path_buf(),
            std::time::Duration::from_secs(300),
            vec![
                "ryeos.append.bundle-events.example-bundle/example_event".to_string(),
                "ryeos.scan.bundle-events.example-bundle/example_event".to_string(),
            ],
            test_provenance(&state, project.path().to_str().unwrap()),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/send".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );

        let append = dispatch(
            rpc(
                "runtime.bundle_events_append",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-bundle-1",
                    "event_kind": "example_event",
                    "chain_id": "example_1",
                    "event_type": "example_planned",
                    "schema_version": 1,
                    "payload": {"example_id": "example_1"},
                    "idempotency_key": "record:example_1",
                    "attachments": [{
                        "name": "checkpoint",
                        "source_path": "models/checkpoint.bin",
                        "media_type": "application/octet-stream"
                    }]
                }),
            ),
            &state,
        )
        .await;
        assert!(append.error.is_none(), "append failed: {:?}", append.error);
        let event_hash = rpc_ok(&append)["event_hash"].as_str().unwrap();
        assert_eq!(rpc_ok(&append)["event"]["bundle_id"], "example-bundle");
        assert_eq!(
            rpc_ok(&append)["event"]["attribution"]["tool"],
            "tool:example-bundle/send"
        );
        assert_eq!(
            rpc_ok(&append)["event"]["attribution"]["actor"],
            runner,
            "actor must be the thread's recorded principal"
        );
        assert_eq!(
            rpc_ok(&append)["event"]["attachments"][0]["name"],
            "checkpoint"
        );

        let materialize = dispatch(
            rpc(
                "runtime.bundle_events_materialize_attachment",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-bundle-1",
                    "event_kind": "example_event",
                    "event_hash": event_hash,
                    "attachment_name": "checkpoint",
                    "destination_path": "models/restored/checkpoint.bin"
                }),
            ),
            &state,
        )
        .await;
        assert!(
            materialize.error.is_none(),
            "materialize failed: {:?}",
            materialize.error
        );
        assert_eq!(
            std::fs::read(project.path().join("models/restored/checkpoint.bin")).unwrap(),
            b"learner-checkpoint"
        );

        let scan = dispatch(
            rpc(
                "runtime.bundle_events_scan",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-bundle-1",
                    "event_kind": "example_event",
                }),
            ),
            &state,
        )
        .await;
        assert!(scan.error.is_none(), "scan failed: {:?}", scan.error);
        assert_eq!(rpc_ok(&scan)["events"].as_array().unwrap().len(), 1);
        assert_eq!(rpc_ok(&scan)["events"][0]["event_hash"], event_hash);
    }

    #[test]
    fn runtime_bundle_events_reject_bundle_id_input_and_missing_cap() {
        on_daemon_worker_stack(runtime_bundle_events_reject_bundle_id_input_and_missing_cap_body);
    }

    async fn runtime_bundle_events_reject_bundle_id_input_and_missing_cap_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-bundle-deny");
        create_running_test_thread(&state, "T-bundle-deny-2");
        let cbt = generate_test_callback_with_context(
            &state,
            "T-bundle-deny",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.append.bundle-events.example-bundle/example_event".to_string()],
            test_provenance(&state, "/test"),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/send".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );

        let caller_bundle_id = dispatch(
            rpc(
                "runtime.bundle_events_append",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-bundle-deny",
                    "bundle_id": "other-bundle",
                    "event_kind": "example_event",
                    "chain_id": "example_1",
                    "event_type": "example_planned",
                    "payload": {}
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&caller_bundle_id)
                .message
                .contains("invalid bundle_events.append params"),
            "got: {}",
            rpc_err(&caller_bundle_id).message
        );

        let cbt = generate_test_callback_with_context(
            &state,
            "T-bundle-deny-2",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/send".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );
        let missing_cap = dispatch(
            rpc(
                "runtime.bundle_events_append",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-bundle-deny-2",
                    "event_kind": "example_event",
                    "chain_id": "example_1",
                    "event_type": "example_planned",
                    "payload": {}
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&missing_cap)
                .message
                .contains("missing required capability"),
            "got: {}",
            rpc_err(&missing_cap).message
        );
    }

    #[test]
    fn runtime_vault_put_get_list_delete_use_callback_bundle_identity_and_caps() {
        on_daemon_worker_stack(
            runtime_vault_put_get_list_delete_use_callback_bundle_identity_and_caps_body,
        );
    }

    async fn runtime_vault_put_get_list_delete_use_callback_bundle_identity_and_caps_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-vault-1");
        let cbt = generate_test_callback_with_context(
            &state,
            "T-vault-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            vec![
                "ryeos.put.vault.example-bundle/oauth".to_string(),
                "ryeos.get.vault.example-bundle/oauth".to_string(),
                "ryeos.list.vault.example-bundle/oauth".to_string(),
                "ryeos.delete.vault.example-bundle/oauth".to_string(),
            ],
            test_provenance(&state, "/test"),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/oauth/connect".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );

        let put = dispatch(
            rpc(
                "runtime.vault_put",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-1",
                    "namespace": "oauth",
                    "key": "google_account_123",
                    "value": "refresh-token"
                }),
            ),
            &state,
        )
        .await;
        assert!(put.error.is_none(), "put failed: {:?}", put.error);
        let vault_ref = rpc_ok(&put)["ref"].as_str().unwrap().to_string();
        assert_eq!(
            vault_ref,
            format!(
                "{}{}",
                "vault://", "bundle/example-bundle/oauth/google_account_123"
            )
        );
        assert!(!rpc_ok(&put).as_object().unwrap().contains_key("value"));

        let get = dispatch(
            rpc(
                "runtime.vault_get",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-1",
                    "ref": vault_ref
                }),
            ),
            &state,
        )
        .await;
        assert!(get.error.is_none(), "get failed: {:?}", get.error);
        assert_eq!(rpc_ok(&get)["value"], "refresh-token");

        let list = dispatch(
            rpc(
                "runtime.vault_list",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-1",
                    "namespace": "oauth"
                }),
            ),
            &state,
        )
        .await;
        assert!(list.error.is_none(), "list failed: {:?}", list.error);
        assert_eq!(rpc_ok(&list)["keys"], json!(["google_account_123"]));

        let delete = dispatch(
            rpc(
                "runtime.vault_delete",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-1",
                    "ref": rpc_ok(&get)["ref"].as_str().unwrap()
                }),
            ),
            &state,
        )
        .await;
        assert!(delete.error.is_none(), "delete failed: {:?}", delete.error);
        assert_eq!(rpc_ok(&delete)["deleted"], true);
    }

    #[test]
    fn runtime_vault_rejects_bundle_id_input_missing_cap_and_other_bundle_ref() {
        on_daemon_worker_stack(
            runtime_vault_rejects_bundle_id_input_missing_cap_and_other_bundle_ref_body,
        );
    }

    async fn runtime_vault_rejects_bundle_id_input_missing_cap_and_other_bundle_ref_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-vault-deny");
        create_running_test_thread(&state, "T-vault-deny-2");
        create_running_test_thread(&state, "T-vault-deny-3");
        let cbt = generate_test_callback_with_context(
            &state,
            "T-vault-deny",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.put.vault.example-bundle/oauth".to_string()],
            test_provenance(&state, "/test"),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/oauth/connect".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );

        let caller_bundle_id = dispatch(
            rpc(
                "runtime.vault_put",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-deny",
                    "bundle_id": "other-bundle",
                    "namespace": "oauth",
                    "key": "google_account_123",
                    "value": "refresh-token"
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&caller_bundle_id)
                .message
                .contains("invalid vault.put params"),
            "got: {}",
            rpc_err(&caller_bundle_id).message
        );

        let cbt = generate_test_callback_with_context(
            &state,
            "T-vault-deny-2",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/oauth/connect".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );
        let missing_cap = dispatch(
            rpc(
                "runtime.vault_put",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-deny-2",
                    "namespace": "oauth",
                    "key": "google_account_123",
                    "value": "refresh-token"
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&missing_cap)
                .message
                .contains("missing required capability"),
            "got: {}",
            rpc_err(&missing_cap).message
        );

        let cbt = generate_test_callback_with_context(
            &state,
            "T-vault-deny-3",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.get.vault.example-bundle/oauth".to_string()],
            test_provenance(&state, "/test"),
            Some("example-bundle".to_string()),
            Some("tool:example-bundle/oauth/connect".to_string()),
            "0".repeat(64),
            serde_json::Value::Null,
            0,
        );
        let other_bundle = dispatch(
            rpc(
                "runtime.vault_get",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-vault-deny-3",
                    "ref": format!("{}{}", "vault://", "bundle/other-bundle/oauth/google_account_123")
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&other_bundle).message.contains("does not match"),
            "got: {}",
            rpc_err(&other_bundle).message
        );
    }

    // ── commands (via runtime.* token-gated) ────────────────────────

    #[test]
    fn runtime_commands_submit_and_claim() {
        on_daemon_worker_stack(runtime_commands_submit_and_claim_body);
    }

    async fn runtime_commands_submit_and_claim_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-cmd-1", "T-cmd-1"))
            .unwrap();

        let cbt = generate_test_callback(
            &state,
            "T-cmd-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );

        // Mark running first — cancel is only allowed on running threads
        let _ = dispatch(
            rpc(
                "runtime.mark_running",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-cmd-1",
                }),
            ),
            &state,
        )
        .await;

        let submit_resp = dispatch(
            rpc(
                "runtime.submit_command",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-cmd-1",
                    "command_type": "cancel",
                }),
            ),
            &state,
        )
        .await;
        assert!(
            submit_resp.error.is_none(),
            "submit failed: {:?}",
            submit_resp.error
        );
        let submitted = rpc_ok(&submit_resp);
        assert_eq!(submitted["command_type"], "cancel");

        let claim_resp = dispatch(
            rpc(
                "runtime.claim_commands",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-cmd-1",
                }),
            ),
            &state,
        )
        .await;
        assert!(
            claim_resp.error.is_none(),
            "claim failed: {:?}",
            claim_resp.error
        );
        let claimed = rpc_ok(&claim_resp);
        let commands = claimed["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0]["command_type"], "cancel");
    }

    // ── per-request MCP auth (wave 5.5 audit closure) ──────────────
    //
    // Three tests covering the trust boundary at runtime.dispatch_action:
    //   1. missing thread_auth_token → bail
    //   2. wrong / unknown thread_auth_token → bail
    //   3. correct thread_auth_token → server-side principal authoritative
    //      (the request body cannot smuggle a different acting principal,
    //      because the param struct is `deny_unknown_fields` and there is
    //      no principal field; the only path to a principal is through
    //      `state.thread_auth.validate(...)`)

    #[test]
    fn dispatch_action_without_thread_auth_token_is_rejected() {
        on_daemon_worker_stack(dispatch_action_without_thread_auth_token_is_rejected_body);
    }

    async fn dispatch_action_without_thread_auth_token_is_rejected_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-tat-missing", "T-tat-missing"))
            .unwrap();
        let cbt = generate_test_callback(
            &state,
            "T-tat-missing",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["*".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );

        // Note: `thread_auth_token` field intentionally absent.
        let resp = dispatch(
            rpc(
                "runtime.dispatch_action",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-tat-missing",
                    "action": {
                        "operation_id": "1".repeat(64),
                        "item_id": "directive:ryeos/agent/core/base",
                        "ref_bindings": {},
                        "thread": "inline",
                    },
                }),
            ),
            &state,
        )
        .await;
        let err = rpc_err(&resp);
        assert!(
            err.message.contains("missing thread_auth_token")
                || err.message.contains("thread_auth_token"),
            "expected missing thread_auth_token error, got: {err:?}"
        );
    }

    #[test]
    fn dispatch_action_with_wrong_thread_auth_token_is_rejected() {
        on_daemon_worker_stack(dispatch_action_with_wrong_thread_auth_token_is_rejected_body);
    }

    async fn dispatch_action_with_wrong_thread_auth_token_is_rejected_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-tat-wrong", "T-tat-wrong"))
            .unwrap();
        let cbt = generate_test_callback(
            &state,
            "T-tat-wrong",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["*".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );

        // Use a syntactically plausible but unminted tat — must not be
        // accepted by ThreadAuthStore.validate.
        let resp = dispatch(rpc("runtime.dispatch_action", json!({
                "callback_token": cbt.token,
                "thread_id": "T-tat-wrong",
                "thread_auth_token": "tat-deadbeef0000000000000000000000000000000000000000000000000000",
                "action": {
                    "operation_id": "1".repeat(64),
                    "item_id": "directive:ryeos/agent/core/base",
                    "ref_bindings": {},
                    "thread": "inline",
                },
            })),
            &state,
        ).await;
        let err = rpc_err(&resp);
        assert!(
            err.message.contains("invalid thread auth token")
                || err.message.contains("thread auth")
                || err.message.contains("thread_auth"),
            "expected invalid-thread-auth error, got: {err:?}"
        );
    }

    #[test]
    fn exact_callback_method_surface_is_enforced_before_runtime_routing() {
        on_daemon_worker_stack(
            exact_callback_method_surface_is_enforced_before_runtime_routing_body,
        );
    }

    async fn exact_callback_method_surface_is_enforced_before_runtime_routing_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-method-surface");
        let cbt = generate_test_callback(
            &state,
            "T-method-surface",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["*".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        assert!(
            state
                .callback_tokens
                .restrict_runtime_methods(
                    &cbt.token,
                    ryeos_app::callback_token::CallbackRuntimeMethodSurface::exact(vec![
                        ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD.to_owned(),
                    ])
                    .unwrap(),
                )
                .unwrap()
        );

        let response = dispatch(
            rpc(
                "runtime.vault_get",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-method-surface",
                }),
            ),
            &state,
        )
        .await;
        let error = rpc_err(&response);
        assert!(
            error
                .message
                .contains("does not authorize runtime method `runtime.vault_get`")
        );
    }

    #[test]
    fn internal_workload_callback_inherits_deadline_without_widening_settlement_authority() {
        on_daemon_worker_stack(
            internal_workload_callback_inherits_deadline_without_widening_settlement_authority_body,
        );
    }

    async fn internal_workload_callback_inherits_deadline_without_widening_settlement_authority_body()
     {
        let (tmp, _state_owner, mut state) = setup_app_state();
        let thread_id = "T-workload-budget";
        create_running_test_thread(&state, thread_id);
        let ledger_owner =
            ryeos_app::test_support::TestAccountingDb::open(&tmp.path().join("workload-budget"))
                .unwrap();
        let ledger = ledger_owner.shared();
        let execution_budget_id = "execution-workload-budget";
        ledger
            .create_execution_account_prepared(execution_budget_id, thread_id, None)
            .unwrap();
        let budget = ledger
            .ensure_execution_resource_budget(
                execution_budget_id,
                &ryeos_engine::launch_envelope_types::AggregateExecutionLimits {
                    duration_seconds: 60,
                    worker_executions: 1,
                    provider_contacts: 1,
                },
            )
            .unwrap();
        let deadline_at_ms = budget.deadline_at_ms.unwrap();
        state.accounting = Some(Arc::clone(&ledger));
        let root = generate_test_callback(
            &state,
            thread_id,
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["*".to_owned()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        let (budget_authority_site_id, ledger_epoch) = ledger.site_identity();
        assert!(state.callback_tokens.set_accounting_scope(
            &root.token,
            ryeos_state::objects::AdmittedAccountingScope {
                budget_authority_site_id,
                ledger_epoch,
                execution_budget_id: execution_budget_id.to_owned(),
                directive_budget_id: None,
            },
        ));
        let root = state
            .callback_tokens
            .validate_token_only(&root.token)
            .unwrap();
        let workload = generate_test_callback(
            &state,
            thread_id,
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.execute.tool.fixture".to_owned()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        assert!(
            state
                .callback_tokens
                .set_accounting_scope(&workload.token, root.accounting_scope.clone().unwrap(),)
        );
        assert!(
            state
                .callback_tokens
                .restrict_runtime_methods(
                    &workload.token,
                    ryeos_app::callback_token::CallbackRuntimeMethodSurface::exact(vec![
                        ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD.to_owned(),
                    ])
                    .unwrap(),
                )
                .unwrap()
        );
        let workload = state
            .callback_tokens
            .validate_token_only(&workload.token)
            .unwrap();
        assert_eq!(workload.accounting_scope, root.accounting_scope);
        enforce_aggregate_work_deadline_at_ms(
            ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD,
            &state,
            Some(&workload),
            deadline_at_ms - 1,
        )
        .unwrap();
        let error = enforce_aggregate_work_deadline_at_ms(
            ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD,
            &state,
            Some(&workload),
            deadline_at_ms,
        )
        .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>(),
            Some(ryeos_executor::dispatch_error::DispatchError::LaunchPreparationFailed {
                code, ..
            }) if code == "budget_exhausted"
        ));
        for method in [
            "runtime.finalize_thread",
            "runtime.complete_command",
            "runtime.provider_attempt_settle",
            "runtime.provider_attempt_release_unissued",
            "runtime.provider_attempt_local_stream_control",
            "runtime.get_thread",
        ] {
            enforce_aggregate_work_deadline_at_ms(method, &state, Some(&root), deadline_at_ms)
                .unwrap();
            assert!(
                workload
                    .runtime_method_surface
                    .permits_runtime_method(method)
                    .is_err()
            );
        }
        assert_eq!(
            ledger
                .execution_resource_budget_snapshot(execution_budget_id)
                .unwrap(),
            Some(budget),
        );

        // The internal entry point requires no kernel peer for dispatch, but
        // cannot bypass a missing inherited ledger to reach child decoding.
        let tat = state
            .thread_auth
            .mint(
                thread_id,
                "user:test".to_owned(),
                workload.effective_caps.clone(),
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();
        state.accounting = None;
        let error = dispatch_runtime_method(
            ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD,
            &json!({
                "callback_token": workload.token,
                "thread_id": thread_id,
                "thread_auth_token": tat.token,
                "action": {},
            }),
            &state,
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("no live accounting ledger"));
        // The ledger closes into the census after every alias is gone.
        drop(state);
        drop(ledger);
        ledger_owner.close().unwrap();
    }

    #[test]
    fn dispatch_action_with_correct_token_uses_server_side_principal() {
        on_daemon_worker_stack(dispatch_action_with_correct_token_uses_server_side_principal_body);
    }

    async fn dispatch_action_with_correct_token_uses_server_side_principal_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-tat-ok");
        let cbt = generate_test_callback(
            &state,
            "T-tat-ok",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["*".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        // Mint a tat for a SPECIFIC principal — this is the value the
        // daemon must use, not anything caller-controllable.
        let tat = state
            .thread_auth
            .mint(
                "T-tat-ok",
                "fp:server-authoritative-principal".to_string(),
                vec!["execute".to_string()],
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();

        // The DispatchActionParams struct is `deny_unknown_fields` and
        // does NOT include a principal field, so the only acting principal
        // available downstream is the one from `thread_auth.validate(...)`.
        // Even attempting to pass an unknown field like `acting_principal`
        // must be rejected at parse time — proving spoofed body principals
        // never reach the inner handler.
        let resp = dispatch(
            rpc(
                "runtime.dispatch_action",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-tat-ok",
                    "thread_auth_token": tat.token.clone(),
                    "acting_principal": "fp:attacker-spoofed-principal",
                    "action": {
                        "operation_id": "1".repeat(64),
                        "item_id": "directive:ryeos/agent/core/base",
                        "ref_bindings": {},
                        "thread": "inline",
                    },
                }),
            ),
            &state,
        )
        .await;
        let err = rpc_err(&resp);
        // Must fail at deserialization — `acting_principal` is unknown.
        // This is the structural proof that body cannot smuggle principal.
        assert!(
            err.message.to_lowercase().contains("unknown field")
                || err.message.contains("acting_principal")
                || err
                    .message
                    .contains("invalid runtime.dispatch_action params"),
            "expected unknown-field rejection of body-side principal, got: {err:?}"
        );

        // Sanity: the same call without the spoof field should make it past
        // auth (it will still fail later because the directive isn't loaded
        // in this minimal test state, but the failure must NOT be auth).
        let resp_clean = dispatch(
            rpc(
                "runtime.dispatch_action",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-tat-ok",
                    "thread_auth_token": tat.token,
                    "action": {
                        "operation_id": "1".repeat(64),
                        "item_id": "directive:ryeos/agent/core/base",
                        "ref_bindings": {},
                        "product_selections": [],
                        "thread": "inline",
                    },
                }),
            ),
            &state,
        )
        .await;
        if let Some(err) = resp_clean.error.as_ref() {
            assert!(
                !err.message.contains("missing thread_auth_token")
                    && !err.message.contains("invalid thread auth token"),
                "auth must succeed; downstream errors are fine: {err:?}"
            );
        }
    }

    #[test]
    fn every_runtime_method_the_server_names_is_classified_for_thread_ceilings() {
        use ryeos_app::callback_token::{
            THREAD_CEILING_ALLOWED_RUNTIME_METHODS, THREAD_CEILING_REFUSED_RUNTIME_METHODS,
        };
        // This file's production text: every `#[cfg(test)]` item blanked, by
        // the shared helper every source guard uses.
        let production =
            super::rust_source_text::production_text("uds/server.rs", include_str!("server.rs"));
        let mut named = std::collections::BTreeSet::new();
        let mut rest = production.as_str();
        while let Some(start) = rest.find("\"runtime.") {
            let after = &rest[start + 1..];
            let end = after
                .find(|c: char| !(c.is_ascii_lowercase() || c == '_' || c == '.'))
                .unwrap_or(after.len());
            if after[end..].starts_with('"') && &after[..end] != "runtime." {
                named.insert(after[..end].to_owned());
            }
            rest = &rest[start + 1..];
        }
        assert!(
            named.len() > 40,
            "the scan found too few method names: {named:?}"
        );
        for method in &named {
            assert!(
                THREAD_CEILING_ALLOWED_RUNTIME_METHODS.contains(&method.as_str())
                    ^ THREAD_CEILING_REFUSED_RUNTIME_METHODS.contains(&method.as_str()),
                "callback method `{method}` is not classified exactly once for thread ceilings"
            );
        }
        for method in THREAD_CEILING_ALLOWED_RUNTIME_METHODS
            .iter()
            .chain(THREAD_CEILING_REFUSED_RUNTIME_METHODS)
        {
            assert!(
                named.contains(*method),
                "classified method `{method}` is not a callback method of this server"
            );
        }
    }

    #[test]
    fn bounded_thread_ceiling_refuses_an_unadmitted_callback_method_before_its_body() {
        on_daemon_worker_stack(
            bounded_thread_ceiling_refuses_an_unadmitted_callback_method_before_its_body_body,
        );
    }

    async fn bounded_thread_ceiling_refuses_an_unadmitted_callback_method_before_its_body_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-ceilinged-vault");
        let cbt = bind_test_callback_owner(
            &state,
            state.callback_tokens.generate_with_context(
                "T-ceilinged-vault",
                std::path::PathBuf::from("/p"),
                std::time::Duration::from_secs(300),
                vec!["*".to_string()],
                test_provenance(&state, "/p"),
                None,
                None,
                "0".repeat(64),
                Some("0".repeat(64)),
                serde_json::Value::Null,
                0,
                ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
                    max_effect_class: ryeos_state::objects::ThreadEffectCeiling::Recorded,
                    workspace_access:
                        ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
                },
            ),
        );
        // Methods that execute something or reach an external effect are
        // refused at the method gate, before any handler parses its params.
        for method in ["runtime.vault_get", "runtime.start_dedicated_session"] {
            let error = dispatch_runtime_method(
                method,
                &json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-ceilinged-vault",
                }),
                &state,
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>(),
                    Some(ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                        code, ..
                    }) if code == "thread_ceiling_route_refused"
                ),
                "expected the typed route refusal for {method}, got: {error:#}"
            );
        }
    }

    #[test]
    fn bounded_thread_ceiling_refuses_detached_dispatch_at_the_call() {
        on_daemon_worker_stack(bounded_thread_ceiling_refuses_detached_dispatch_at_the_call_body);
    }

    async fn bounded_thread_ceiling_refuses_detached_dispatch_at_the_call_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-ceilinged");
        let cbt = bind_test_callback_owner(
            &state,
            state.callback_tokens.generate_with_context(
                "T-ceilinged",
                std::path::PathBuf::from("/p"),
                std::time::Duration::from_secs(300),
                vec!["*".to_string()],
                test_provenance(&state, "/p"),
                None,
                None,
                "0".repeat(64),
                Some("0".repeat(64)),
                serde_json::Value::Null,
                0,
                ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
                    max_effect_class: ryeos_state::objects::ThreadEffectCeiling::Recorded,
                    workspace_access:
                        ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
                },
            ),
        );
        let tat = state
            .thread_auth
            .mint(
                "T-ceilinged",
                "fp:server-authoritative-principal".to_string(),
                vec!["execute".to_string()],
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();
        // A spawn mode other than a unary inline call has no exact child
        // preflight to judge, so a ceilinged thread cannot reach it; the
        // refusal comes at the dispatch call itself, before any child exists.
        let error = ryeos_executor::execution::runtime_dispatch::handle(
            &json!({
                "callback_token": cbt.token,
                "thread_id": "T-ceilinged",
                "thread_auth_token": tat.token,
                "action": {
                    "operation_id": "1".repeat(64),
                    "item_id": "tool:test/ceilinged",
                    "ref_bindings": {},
                    "product_selections": [],
                    "thread": "detached",
                },
            }),
            &state,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>(),
                Some(ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                    code, ..
                }) if code == "thread_ceiling_spawn_mode_refused"
            ),
            "expected the typed spawn-mode refusal, got: {error:#}"
        );
    }

    fn detach_test_grant(detached: bool) -> ryeos_app::callback_token::AdmittedWorkloadClientGrant {
        let mut grant = ryeos_app::callback_token::AdmittedWorkloadClientGrant {
            schema: ryeos_app::callback_token::AdmittedWorkloadClientGrant::SCHEMA,
            protocol: ryeos_runtime::workload_client::WORKLOAD_CLIENT_PROTOCOL.to_owned(),
            chain_root_id: "T-grant-detach".to_owned(),
            placement_thread_id: "T-grant-detach".to_owned(),
            owner_principal: format!("fp:{}", "a".repeat(64)),
            origin_site_id: "site:source".to_owned(),
            worker_instance_id: "worker-1".to_owned(),
            worker_boot_epoch: 1,
            worker_boot_identity_hash: "b".repeat(64),
            root_launch_capsule_hash: "c".repeat(64),
            session_capsule_hash: "d".repeat(64),
            project_authority_digest: "e".repeat(64),
            request_digest: "f".repeat(64),
            caller_scope_digest: "1".repeat(64),
            operator_grant_digest: "2".repeat(64),
            root_delegation_digest: "3".repeat(64),
            node_policy_generation_digest: "4".repeat(64),
            ingresses: vec![ryeos_runtime::workload_client::WorkloadClientIngress::Cli],
            executions: vec![
                ryeos_runtime::workload_client::WorkloadClientExecutionCeiling {
                    item_ref: "tool:test/detachable".to_owned(),
                    ref_bindings: std::collections::BTreeMap::new(),
                    calls: vec![ryeos_runtime::workload_client::WorkloadClientCallCeiling::Default],
                    effect_classes: vec!["live".to_owned(), "recorded".to_owned()],
                    workspace_access:
                        ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration,
                    detached,
                    collect: false,
                },
            ],
            execution_product_selections: std::collections::BTreeMap::new(),
            execution_presentation: serde_json::Value::Null,
            effective_caps: vec!["ryeos.execute.tool.test/detachable".to_owned()],
            max_in_flight: 2,
            max_invocations_per_boot: 8,
            max_lifetime_seconds: 300,
            max_request_bytes: 4096,
            max_collect_result_bytes: 4096,
        };
        grant.execution_presentation = serde_json::Value::Array(
            grant
                .executions
                .iter()
                .map(|ceiling| {
                    json!({
                        "authority": ryeos_runtime::workload_client::execution_ceiling_presentation(ceiling)
                    })
                })
                .collect(),
        );
        grant
    }

    #[test]
    fn grant_bearing_detached_call_is_judged_at_the_call_before_any_intent_exists() {
        on_daemon_worker_stack(
            grant_bearing_detached_call_is_judged_at_the_call_before_any_intent_exists_body,
        );
    }

    async fn grant_bearing_detached_call_is_judged_at_the_call_before_any_intent_exists_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-grant-detach");
        let cbt = generate_test_callback(
            &state,
            "T-grant-detach",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.execute.tool.test/detachable".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        assert!(
            state
                .callback_tokens
                .set_workload_client_grant(&cbt.token, detach_test_grant(false))
                .unwrap()
        );
        let call = |item_id: &str, bindings: serde_json::Value| {
            json!({
                "callback_token": cbt.token,
                "thread_id": "T-grant-detach",
                "thread_auth_token": "tat-not-reached",
                "action": {
                    "operation_id": "1".repeat(64),
                    "item_id": item_id,
                    "ref_bindings": bindings,
                    "product_selections": [],
                    "thread": "detached",
                },
            })
        };
        // The grant does not opt the item in: refused with its own code.
        let error = ryeos_executor::execution::runtime_dispatch::handle(
            &call("tool:test/detachable", json!({})),
            &state,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>(),
                Some(ryeos_executor::dispatch_error::DispatchError::LaunchPolicyForbidden {
                    code, ..
                }) if code == "workload_detach_not_opted_in"
            ),
            "expected the typed not-opted-in refusal, got: {error:#}"
        );
        assert!(
            state
                .state_store
                .runtime_action_intents()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn opted_in_detached_call_still_refuses_outside_the_grant_before_any_intent_exists() {
        on_daemon_worker_stack(
            opted_in_detached_call_still_refuses_outside_the_grant_before_any_intent_exists_body,
        );
    }

    async fn opted_in_detached_call_still_refuses_outside_the_grant_before_any_intent_exists_body()
    {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-grant-detach");
        let cbt = generate_test_callback(
            &state,
            "T-grant-detach",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.execute.tool.test/detachable".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        assert!(
            state
                .callback_tokens
                .set_workload_client_grant(&cbt.token, detach_test_grant(true))
                .unwrap()
        );
        let call = |item_id: &str, bindings: serde_json::Value| {
            json!({
                "callback_token": cbt.token,
                "thread_id": "T-grant-detach",
                "thread_auth_token": "tat-not-reached",
                "action": {
                    "operation_id": "1".repeat(64),
                    "item_id": item_id,
                    "ref_bindings": bindings,
                    "product_selections": [],
                    "thread": "detached",
                },
            })
        };
        // A ref binding the grant never listed, and an item it never listed,
        // are refused by the grant's own surface check; neither reaches an
        // intent row.
        for (item, bindings) in [
            ("tool:test/detachable", json!({"input": "knowledge:x/y"})),
            ("tool:test/unlisted", json!({})),
        ] {
            let error =
                ryeos_executor::execution::runtime_dispatch::handle(&call(item, bindings), &state)
                    .await
                    .unwrap_err();
            assert!(
                error.to_string().contains("outside the admitted grant"),
                "expected the grant surface refusal for {item}, got: {error:#}"
            );
            assert!(
                state
                    .state_store
                    .runtime_action_intents()
                    .unwrap()
                    .is_empty()
            );
        }
        // The opted-in, in-surface call passes the grant gate and is stopped
        // later (it carries no trusted ingress provenance): not by the opt-in.
        let error = ryeos_executor::execution::runtime_dispatch::handle(
            &call("tool:test/detachable", json!({})),
            &state,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("no trusted ingress provenance"),
            "expected the call to pass the grant gate, got: {error:#}"
        );
        assert!(
            state
                .state_store
                .runtime_action_intents()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn runtime_callback_with_empty_caps_is_denied_at_uds_boundary() {
        on_daemon_worker_stack(runtime_callback_with_empty_caps_is_denied_at_uds_boundary_body);
    }

    async fn runtime_callback_with_empty_caps_is_denied_at_uds_boundary_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-caps-empty");
        let cbt = generate_test_callback(
            &state,
            "T-caps-empty",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance_with_live_kinds("/p"),
            "0".repeat(64),
        );
        let tat = state
            .thread_auth
            .mint(
                "T-caps-empty",
                "fp:server-authoritative-principal".to_string(),
                vec!["execute".to_string()],
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();

        let resp = dispatch(
            rpc(
                "runtime.dispatch_action",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-caps-empty",
                    "thread_auth_token": tat.token,
                    "action": {
                        "operation_id": "1".repeat(64),
                        "item_id": "directive:ryeos/agent/core/base",
                        "ref_bindings": {},
                        "product_selections": [],
                        "thread": "inline",
                    },
                }),
            ),
            &state,
        )
        .await;
        let err = rpc_err(&resp);
        assert!(
            err.code == "missing_cap"
                && err.message.contains(
                    "missing required capability: ryeos.execute.directive.ryeos/agent/core/base"
                ),
            "expected UDS boundary missing-cap denial from empty callback caps, got: {err:?}"
        );
    }

    #[test]
    fn runtime_callback_with_wildcard_caps_is_allowed_past_uds_boundary() {
        on_daemon_worker_stack(
            runtime_callback_with_wildcard_caps_is_allowed_past_uds_boundary_body,
        );
    }

    async fn runtime_callback_with_wildcard_caps_is_allowed_past_uds_boundary_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        create_running_test_thread(&state, "T-caps-wild");
        let cbt = generate_test_callback(
            &state,
            "T-caps-wild",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.*".to_string()],
            test_provenance_with_live_kinds("/p"),
            "0".repeat(64),
        );
        let tat = state
            .thread_auth
            .mint(
                "T-caps-wild",
                "fp:server-authoritative-principal".to_string(),
                vec!["execute".to_string()],
                None,
                state.threads.site_id(),
                state.threads.site_id(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();

        let resp = dispatch(
            rpc(
                "runtime.dispatch_action",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-caps-wild",
                    "thread_auth_token": tat.token,
                    "action": {
                        "operation_id": "1".repeat(64),
                        "item_id": "directive:ryeos/agent/core/base",
                        "ref_bindings": {},
                        "product_selections": [],
                        "thread": "inline",
                    },
                }),
            ),
            &state,
        )
        .await;

        if let Some(err) = resp.error.as_ref() {
            assert!(
                !err.message.contains("deny-all")
                    && !err.message.contains("required cap")
                    && !err.message.contains("effective_caps"),
                "wildcard caps must pass UDS cap enforcement; downstream errors are fine: {err:?}"
            );
        }
    }

    #[test]
    fn runtime_dispatch_future_has_bounded_inline_size() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let params = json!({});
        let dispatch = dispatch_runtime_method(
            "runtime.dedicated_session_command_observation",
            &params,
            &state,
            None,
        );
        let inline_bytes = std::mem::size_of_val(&dispatch);
        assert!(
            inline_bytes <= 64 * 1024,
            "runtime dispatcher retains {inline_bytes} inline bytes for every method"
        );
    }

    #[test]
    fn dedicated_session_command_observation_requires_exact_root_and_command_cap() {
        on_daemon_worker_stack(
            dedicated_session_command_observation_requires_exact_root_and_command_cap_body,
        );
    }

    async fn dedicated_session_command_observation_requires_exact_root_and_command_cap_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        for thread_id in ["T-observation", "T-other", "T-no-command-cap"] {
            create_running_test_thread(&state, thread_id);
        }
        let allowed = generate_test_callback(
            &state,
            "T-observation",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            vec!["ryeos.runtime.dedicated_session.command".to_string()],
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );

        let same_root = dispatch(
            rpc(
                "runtime.dedicated_session_command_observation",
                json!({
                    "callback_token":allowed.token.clone(),
                    "thread_id":"T-observation",
                    "command_sequence":1,
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&same_root)
                .message
                .contains("dedicated session is not admitted"),
            "the exact authorized root must reach the durable projection lookup: {:?}",
            same_root.error
        );

        let other_root = dispatch(
            rpc(
                "runtime.dedicated_session_command_observation",
                json!({
                    "callback_token":allowed.token,
                    "thread_id":"T-other",
                    "command_sequence":1,
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&other_root)
                .message
                .contains("does not match thread_id"),
            "a callback token must not inspect another root: {:?}",
            other_root.error
        );

        let denied = generate_test_callback(
            &state,
            "T-no-command-cap",
            std::path::PathBuf::from("/p"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/p"),
            "0".repeat(64),
        );
        let no_cap = dispatch(
            rpc(
                "runtime.dedicated_session_command_observation",
                json!({
                    "callback_token":denied.token,
                    "thread_id":"T-no-command-cap",
                    "command_sequence":1,
                }),
            ),
            &state,
        )
        .await;
        assert!(
            rpc_err(&no_cap)
                .message
                .contains("ryeos.runtime.dedicated_session.command"),
            "command observation must require admitted command authority: {:?}",
            no_cap.error
        );
    }

    // ── facets (via runtime.* token-gated) ─────────────────────────

    #[test]
    fn runtime_get_facets_returns_empty_for_new_thread() {
        on_daemon_worker_stack(runtime_get_facets_returns_empty_for_new_thread_body);
    }

    async fn runtime_get_facets_returns_empty_for_new_thread_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-facets-1", "T-facets-1"))
            .unwrap();

        let cbt = generate_test_callback(
            &state,
            "T-facets-1",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(&state, "/test"),
            "0".repeat(64),
        );
        let resp = dispatch(
            rpc(
                "runtime.get_facets",
                json!({
                    "callback_token": cbt.token,
                    "thread_id": "T-facets-1",
                }),
            ),
            &state,
        )
        .await;
        // Empty facets is OK — new thread has no facets
        if resp.error.is_none() {
            let result = rpc_ok(&resp);
            assert!(result.is_object());
        }
    }

    // ── chain-scoped callback authorization ─────────────────────────
    //
    // A successor's callback token may READ any thread in its own chain (to
    // rehydrate predecessors) but may only WRITE its exact thread, and may not
    // read into another chain.

    /// Predecessor `T-pred` + successor `T-succ` in chain `T-pred`, plus a token
    /// minted for the successor.
    fn chain_with_successor(state: &AppState) -> ryeos_app::callback_token::CallbackCapability {
        state
            .threads
            .create_thread_for_test(&make_create_params("T-pred", "T-pred"))
            .unwrap();
        state.threads.mark_running("T-pred").unwrap();
        // Successor shares the predecessor's chain root.
        state
            .threads
            .create_thread_for_test(&make_create_params("T-succ", "T-pred"))
            .unwrap();
        generate_test_callback(
            state,
            "T-succ",
            std::path::PathBuf::from("/test"),
            std::time::Duration::from_secs(300),
            Vec::new(),
            test_provenance(state, "/test"),
            "0".repeat(64),
        )
    }

    #[test]
    fn successor_token_can_read_predecessor_in_chain() {
        on_daemon_worker_stack(successor_token_can_read_predecessor_in_chain_body);
    }

    async fn successor_token_can_read_predecessor_in_chain_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let succ = chain_with_successor(&state);

        // get_thread on the predecessor — a cross-thread read within the chain.
        let resp = dispatch(
            rpc(
                "runtime.get_thread",
                json!({"callback_token": succ.token, "thread_id": "T-pred"}),
            ),
            &state,
        )
        .await;
        assert!(
            resp.error.is_none(),
            "chain read of predecessor must pass: {resp:?}"
        );

        // replay by predecessor thread_id, and by chain_root_id — both reads.
        for params in [
            json!({"callback_token": succ.token, "thread_id": "T-pred"}),
            json!({"callback_token": succ.token, "chain_root_id": "T-pred"}),
        ] {
            let resp = dispatch(rpc("runtime.replay_events", params), &state).await;
            assert!(resp.error.is_none(), "chain replay must pass: {resp:?}");
        }
    }

    #[test]
    fn successor_token_cannot_write_predecessor() {
        on_daemon_worker_stack(successor_token_cannot_write_predecessor_body);
    }

    async fn successor_token_cannot_write_predecessor_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let succ = chain_with_successor(&state);

        // Writes/lifecycle stay exact-thread: the successor token must not
        // append to, finalize, or mark-running the predecessor.
        for method in [
            "runtime.append_event",
            "runtime.finalize_thread",
            "runtime.mark_running",
            "runtime.request_continuation",
            "runtime.publish_artifact",
            "runtime.publish_state_anchor",
            "runtime.publish_project_observation",
        ] {
            let resp = dispatch(
                rpc(
                    method,
                    json!({
                        "callback_token": succ.token,
                        "thread_id": "T-pred",
                        "status": "completed",
                        "event": {"event_type": "cognition_in", "payload": {}},
                    }),
                ),
                &state,
            )
            .await;
            assert!(
                resp.error.is_some(),
                "{method} against predecessor must be rejected for a successor token"
            );
        }
    }

    #[test]
    fn token_cannot_read_another_chain() {
        on_daemon_worker_stack(token_cannot_read_another_chain_body);
    }

    async fn token_cannot_read_another_chain_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        let succ = chain_with_successor(&state);

        // A thread in a DIFFERENT chain.
        state
            .threads
            .create_thread_for_test(&make_create_params("T-other", "T-other"))
            .unwrap();

        let resp = dispatch(
            rpc(
                "runtime.get_thread",
                json!({"callback_token": succ.token, "thread_id": "T-other"}),
            ),
            &state,
        )
        .await;
        assert!(
            resp.error.is_some(),
            "reading a thread outside the token's chain must be rejected"
        );
    }

    // ── threads/input handler response contract ─────────────────────

    #[test]
    fn threads_input_refuses_follow_up_to_non_continuable_kind() {
        on_daemon_worker_stack(threads_input_refuses_follow_up_to_non_continuable_kind_body);
    }

    async fn threads_input_refuses_follow_up_to_non_continuable_kind_body() {
        // A follow-up to a settled source whose KIND cannot chain-fold (here
        // `system_task`) is an EXPECTED, structured refusal at the API boundary
        // — delivery=refused, thread_id=null, and daemon-authored
        // execution.supports_continuation=false — NOT a 500 from the deeper
        // lifecycle guard. The client gates on this fact; the server enforces it
        // as defense-in-depth for a stale/third-party client.
        use ryeos_app::handler_context::HandlerContext;

        let (_tmp, _state_owner, state) = setup_app_state();
        let state = std::sync::Arc::new(state);

        // Completed `system_task` predecessor owned by the test key.
        let mut predecessor = make_create_params("T-pred", "T-pred");
        predecessor.requested_by = Some(OWNER_KEY.to_string());
        state.threads.create_thread_for_test(&predecessor).unwrap();
        state.threads.mark_running("T-pred").unwrap();
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-pred".to_string(),
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result: Some(json!({"a": 1})),
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();

        let ctx = HandlerContext::new(OWNER_KEY.to_string(), Vec::new(), true);
        let req: ryeos_api::handlers::threads_input::Request = serde_json::from_value(json!({
            "input": "again",
            "target": {"kind": "thread", "thread_id": "T-pred"},
        }))
        .unwrap();
        let resp = ryeos_api::handlers::threads_input::handle(req, ctx, state.clone())
            .await
            .expect("a non-continuable kind is a refusal, not an error");

        assert_eq!(resp["delivery"], "refused");
        assert!(resp["thread_id"].is_null());
        assert_eq!(resp["execution"]["supports_continuation"], false);
        assert!(
            resp["notice"]
                .as_str()
                .unwrap_or_default()
                .contains("system_task"),
            "notice must name the non-continuable kind: {resp:?}"
        );
    }

    // ── client-facing thread projections carry daemon-authored execution facts ──
    //
    // These pin the WIRING of the continuation-authority surfacing: every
    // client-facing thread projection (`threads.get` / `list` / `children` /
    // `chain`) flattens the thread fields and nests an
    // `execution.supports_continuation` the client gates on, and the list rows
    // carry the chain-head edges (`upstream_thread_id` / `successor_thread_id`).
    //
    // These rows use the harness's internal non-continuable `system_task`
    // profile, so the value here is always `false`.
    // That is the right thing to assert at this layer: `supports_continuation`'s
    // true/false value is the kind profile's concern (covered in
    // `kind_profiles`), while the risk THIS change introduces is whether every
    // projection is decorated and shaped correctly. A directive→true /
    // graph→false contrast belongs to a full-daemon harness that loads real
    // signed kind schemas.

    /// Build a completed predecessor `T-pred` with a braided continuation
    /// successor `T-succ` (a real `thread_continued` handoff), so projections
    /// expose `successor_thread_id` / `upstream_thread_id` and the chain view
    /// returns both. Mirrors an operator follow-up onto a settled turn.
    fn pred_with_continuation_successor(state: &AppState) {
        use ryeos_app::state_store::NewThreadRecord;
        state
            .threads
            .create_thread_for_test(&make_create_params("T-pred", "T-pred"))
            .unwrap();
        state.threads.mark_running("T-pred").unwrap();
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-pred".to_string(),
                status: "completed".to_string(),
                outcome_code: Some("success".to_string()),
                result: None,
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        state
            .state_store
            .create_continuation_for_test(
                &NewThreadRecord {
                    thread_id: "T-succ".to_string(),
                    chain_root_id: "T-pred".to_string(),
                    kind: "system_task".to_string(),
                    item_ref: "directive:test/directive".to_string(),
                    executor_ref: "test/executor".to_string(),
                    launch_mode: "wait".to_string(),
                    current_site_id: "site:test".to_string(),
                    origin_site_id: "site:test".to_string(),
                    upstream_thread_id: Some("T-pred".to_string()),
                    requested_by: Some("user:test".to_string()),
                    backend_kind: None,
                    project_root: None,
                    project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
                    base_project_snapshot_hash: None,
                    usage_subject: None,
                    usage_subject_asserted_by: None,
                    captured_history_policy: None,
                    owner: Some(ryeos_app::state_store::fixture_owner()),
                },
                "T-pred",
                "T-pred",
                Some("follow-up"),
            )
            .unwrap();
    }

    #[test]
    fn thread_get_view_carries_execution_facts() {
        on_daemon_worker_stack(thread_get_view_carries_execution_facts_body);
    }

    async fn thread_get_view_carries_execution_facts_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-1", "T-1"))
            .unwrap();

        let view = state
            .threads
            .get_thread_view("T-1")
            .unwrap()
            .expect("thread exists");
        let v = serde_json::to_value(&view).unwrap();

        // Flatten: the thread fields stay at the top level.
        assert_eq!(v["thread_id"], "T-1");
        assert_eq!(v["kind"], "system_task");
        // Daemon-authored execution facts, nested under `execution`.
        assert_eq!(v["execution"]["supports_continuation"], false);
    }

    #[test]
    fn thread_list_carries_execution_and_head_fields() {
        on_daemon_worker_stack(thread_list_carries_execution_and_head_fields_body);
    }

    async fn thread_list_carries_execution_and_head_fields_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        pred_with_continuation_successor(&state);

        let listing = state.threads.list_threads_filtered(100, None).unwrap();
        let rows = listing["threads"].as_array().expect("threads array");
        let row = |id: &str| {
            rows.iter()
                .find(|r| r["thread_id"] == id)
                .unwrap_or_else(|| panic!("row {id} missing from list: {listing:#?}"))
        };

        let pred = row("T-pred");
        let succ = row("T-succ");

        // Every row decorated.
        assert_eq!(pred["execution"]["supports_continuation"], false);
        assert_eq!(succ["execution"]["supports_continuation"], false);

        // Chain-head edges: the predecessor points at its successor; the
        // successor (the head — no successor of its own) points back upstream.
        assert_eq!(pred["successor_thread_id"], "T-succ");
        assert!(pred["upstream_thread_id"].is_null());
        assert_eq!(succ["upstream_thread_id"], "T-pred");
        assert!(succ["successor_thread_id"].is_null());
    }

    #[test]
    fn thread_chain_decorates_every_row() {
        on_daemon_worker_stack(thread_chain_decorates_every_row_body);
    }

    async fn thread_chain_decorates_every_row_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        pred_with_continuation_successor(&state);

        let chain = state
            .threads
            .get_chain("T-pred")
            .unwrap()
            .expect("chain exists");
        let v = serde_json::to_value(&chain).unwrap();
        let threads = v["threads"].as_array().expect("chain threads");
        assert!(
            threads.len() >= 2,
            "chain holds predecessor + successor: {v:#?}"
        );
        for t in threads {
            assert!(
                t["execution"]["supports_continuation"].is_boolean(),
                "every chain thread is decorated: {t:#?}"
            );
        }
    }

    #[test]
    fn thread_children_decorate_every_row() {
        on_daemon_worker_stack(thread_children_decorate_every_row_body);
    }

    async fn thread_children_decorate_every_row_body() {
        let (_tmp, _state_owner, state) = setup_app_state();
        state
            .threads
            .create_thread_for_test(&make_create_params("T-parent", "T-parent"))
            .unwrap();
        // A child is a thread whose `upstream_thread_id` points at the parent
        // (edges are derived from that link).
        let mut child = make_create_params("T-child", "T-parent");
        child.upstream_thread_id = Some("T-parent".to_string());
        state.threads.create_thread_for_test(&child).unwrap();

        let children = state.threads.list_children("T-parent").unwrap();
        let v = serde_json::to_value(&children).unwrap();
        let rows = v.as_array().expect("children array");
        assert!(
            !rows.is_empty(),
            "parent has a child via upstream edge: {v:#?}"
        );
        for c in rows {
            assert!(
                c["execution"]["supports_continuation"].is_boolean(),
                "every child is decorated: {c:#?}"
            );
            // Flatten: thread fields stay at the top level.
            assert!(
                c["thread_id"].is_string(),
                "flattened thread fields top-level"
            );
        }
    }
}
