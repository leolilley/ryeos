use std::path::PathBuf;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::callback::*;
use crate::daemon_rpc::{DaemonRpcClient, RpcError};

// A one-MiB chunk expands to about 1.4 MiB in padded base64. Ordinary
// consumer evidence permits five MiB of canonical JSON; MessagePack doubles
// can occupy nine bytes where JSON uses three (for example, 0.0). Reserve
// three times that evidence allowance plus one MiB for the retained envelope.
const CONSUMER_TRANSCRIPT_RESPONSE_MAX_BYTES: usize = 2 * 1024 * 1024;
const CONSUMER_RESPONSE_MAX_BYTES: usize = 16 * 1024 * 1024;

pub struct UdsRuntimeClient {
    rpc: DaemonRpcClient,
    callback_token: String,
    thread_auth_token: String,
}

impl UdsRuntimeClient {
    pub fn new(socket_path: PathBuf, callback_token: String, thread_auth_token: String) -> Self {
        Self {
            rpc: DaemonRpcClient::new(socket_path),
            callback_token,
            thread_auth_token,
        }
    }

    pub fn from_env() -> Result<Self, CallbackError> {
        let path = crate::daemon_rpc::resolve_daemon_socket_path(None);
        Self::from_environment(
            path,
            std::env::var("RYEOSD_CALLBACK_TOKEN").ok(),
            std::env::var("RYEOSD_THREAD_AUTH_TOKEN").ok(),
        )
    }

    fn from_environment(
        path: PathBuf,
        callback_token: Option<String>,
        thread_auth_token: Option<String>,
    ) -> Result<Self, CallbackError> {
        let token = callback_token.ok_or_else(|| {
            CallbackError::Transport(anyhow::anyhow!(
                "RYEOSD_CALLBACK_TOKEN must be set by daemon"
            ))
        })?;
        let tat = thread_auth_token.ok_or_else(|| {
            CallbackError::Transport(anyhow::anyhow!(
                "RYEOSD_THREAD_AUTH_TOKEN must be set by daemon"
            ))
        })?;
        Ok(Self::new(path, token, tat))
    }

    fn map_rpc_error(err: RpcError) -> CallbackError {
        match err {
            RpcError::RequestFailed {
                code,
                message,
                retryable,
                ..
            } => CallbackError::ActionFailed {
                code,
                message,
                retryable,
            },
            other => CallbackError::Transport(other.into()),
        }
    }

    fn inject_callback_token(&self, params: &mut Value) {
        if let Some(map) = params.as_object_mut() {
            if !self.callback_token.is_empty() {
                map.insert("callback_token".to_string(), json!(self.callback_token));
            }
            if !self.thread_auth_token.is_empty() {
                map.insert(
                    "thread_auth_token".to_string(),
                    json!(self.thread_auth_token),
                );
            }
        }
    }

    /// Read authenticated consumer record inputs for this exact verifier root.
    /// Selection is closed to the static scenario; operation and prerequisite
    /// identities are derived from the sealed purpose by the daemon.
    /// No executable, provider credential or contact permission is returned.
    pub async fn consumer_verification_inputs(
        &self,
        thread_id: &str,
        selection: Value,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "selection": selection,
        });
        self.inject_callback_token(&mut params);
        self.consumer_callback_until("runtime.consumer_verification_inputs", params, deadline)
            .await
    }

    /// Start one exact consumer attempt. The daemon owns executable selection,
    /// archive creation and the original deadline; record semantics stay here.
    pub async fn consumer_verification_start(
        &self,
        thread_id: &str,
        qualification_operation_id: &str,
        coordinate: Value,
        record: &str,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "qualification_operation_id": qualification_operation_id,
            "coordinate": coordinate,
            "record": record,
        });
        self.inject_callback_token(&mut params);
        self.consumer_callback_until("runtime.consumer_verification_start", params, deadline)
            .await
    }

    /// Terminate the exact restored qualification occurrence through its
    /// existing one-shot journal. Provider death is not namespace settlement.
    pub async fn consumer_verification_settle(
        &self,
        thread_id: &str,
        qualification_operation_id: &str,
        coordinate: Value,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "qualification_operation_id": qualification_operation_id,
            "coordinate": coordinate,
        });
        self.inject_callback_token(&mut params);
        self.consumer_callback_until("runtime.consumer_verification_settle", params, deadline)
            .await
    }

    /// Observe one exact retained consumer attempt without starting provider work.
    pub async fn consumer_verification_observe(
        &self,
        thread_id: &str,
        qualification_operation_id: &str,
        coordinate: Value,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "qualification_operation_id": qualification_operation_id,
            "coordinate": coordinate,
        });
        self.inject_callback_token(&mut params);
        self.consumer_callback_until("runtime.consumer_verification_observe", params, deadline)
            .await
    }

    /// Read one ordered chunk from the exact retained Q Worker transcript.
    /// This reuses protected observation and the caller's original deadline;
    /// it cannot request arbitrary CAS content or restart consumer work.
    pub async fn consumer_verification_transcript_chunk(
        &self,
        thread_id: &str,
        qualification_operation_id: &str,
        coordinate: Value,
        selection: Value,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "qualification_operation_id": qualification_operation_id,
            "coordinate": coordinate,
            "transcript_chunk": selection,
        });
        self.inject_callback_token(&mut params);
        self.consumer_callback_until("runtime.consumer_verification_observe", params, deadline)
            .await
    }

    /// Bound the whole connection/write/read operation by one original clock.
    /// Dropping a timed-out dedicated connection cannot replay request bytes;
    /// a daemon-side contact owner remains retained and requires observation.
    async fn consumer_callback_until(
        &self,
        method: &str,
        params: Value,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<Value, CallbackError> {
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            return Err(Self::map_rpc_error(RpcError::Timeout {
                method: method.into(),
                timeout_secs: 0,
            }));
        }
        let maximum_response_bytes = if params.get("transcript_chunk").is_some() {
            CONSUMER_TRANSCRIPT_RESPONSE_MAX_BYTES
        } else {
            CONSUMER_RESPONSE_MAX_BYTES
        };
        self.rpc
            .request_dedicated_with_response_limit(method, params, deadline, maximum_response_bytes)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Read the pre-launch producer source pinned by this root's sealed
    /// qualification purpose. This selects no executable or child attempt.
    pub async fn scoped_child_expected_source(
        &self,
        thread_id: &str,
        scenario_id: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "scenario_id": scenario_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.scoped_child_expected_source", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Read the root's protected pre-launch isolation class. No child attempt
    /// is selected or started by this point read.
    pub async fn scoped_child_expected_isolation_class(
        &self,
        thread_id: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.scoped_child_expected_isolation_class", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Start the finite producer selected by a signed qualification scenario.
    /// The caller supplies no executable, recipe, scope or attempt identity.
    /// An ambiguous transport result must be reconciled with
    /// `resume_scoped_child`, never by launching a different scenario.
    pub async fn start_scoped_child(
        &self,
        thread_id: &str,
        scenario_id: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "scenario_id": scenario_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.scoped_child_start", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Recover only the exact retained same-generation attempt locator after
    /// a lost START acknowledgement. This method cannot mint work.
    pub async fn resume_scoped_child(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.scoped_child_resume", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Observe one retained attempt. Its response can take the signed child
    /// wall time, so use a dedicated connection; the daemon's callback and
    /// recipe deadlines bound the operation rather than the shared RPC timer.
    pub async fn observe_scoped_child(
        &self,
        thread_id: &str,
        attempt_id: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "attempt_id": attempt_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request_dedicated("runtime.scoped_child_observe", params, None)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Cleanup-only retirement of one exact released attempt. The daemon
    /// durably fences natural observation before checked process/scope abort.
    /// Repeating the same coordinates after a lost response cannot relaunch
    /// work or manufacture a clean producer observation.
    pub async fn abort_scoped_child(
        &self,
        thread_id: &str,
        attempt_id: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "attempt_id": attempt_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request_dedicated("runtime.scoped_child_abort", params, None)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Write one signed-bounded frame to the exact retained child. A lost
    /// response may repeat these same coordinates only to recover a durable
    /// delivered ACK; a pending write is never sent again.
    pub async fn write_scoped_child(
        &self,
        thread_id: &str,
        attempt_id: &str,
        sequence: u32,
        bytes: &[u8],
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "attempt_id": attempt_id,
            "sequence": sequence,
            "bytes": bytes,
        });
        self.inject_callback_token(&mut params);
        self.rpc
            .request_dedicated("runtime.scoped_child_write", params, None)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Read the existing bounded capture from an explicit byte offset. A
    /// repeated offset is safe after a lost response; it never touches input.
    pub async fn read_scoped_child(
        &self,
        thread_id: &str,
        attempt_id: &str,
        offset: u64,
        maximum_bytes: u32,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "attempt_id": attempt_id,
            "offset": offset,
            "maximum_bytes": maximum_bytes,
        });
        self.inject_callback_token(&mut params);
        self.rpc
            .request_dedicated("runtime.scoped_child_read", params, None)
            .await
            .map_err(Self::map_rpc_error)
    }

    /// Ordered input EOF. This is not a child-exit or scope-empty receipt.
    pub async fn close_scoped_child_input(
        &self,
        thread_id: &str,
        attempt_id: &str,
        sequence: u32,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "attempt_id": attempt_id,
            "sequence": sequence,
        });
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.scoped_child_close_input", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    fn serialize_dispatch_action_request(
        request: DispatchActionRequest,
    ) -> Result<(Value, bool), CallbackError> {
        match (
            request.hook_dispatch.is_some(),
            request.action.operation_id.as_deref(),
        ) {
            (true, None) => {}
            (true, Some(_)) => {
                return Err(CallbackError::Transport(anyhow::anyhow!(
                    "hook callback action cannot carry an ordinary operation_id"
                )));
            }
            (false, Some(operation_id))
                if crate::callback::valid_action_operation_id(operation_id) => {}
            (false, Some(_)) => {
                return Err(CallbackError::Transport(anyhow::anyhow!(
                    "ordinary callback action operation_id is not a canonical lowercase SHA-256 digest"
                )));
            }
            (false, None) => {
                return Err(CallbackError::Transport(anyhow::anyhow!(
                    "ordinary callback action has no operation_id"
                )));
            }
        }
        let inline = request.action.thread == "inline";
        let params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize runtime.dispatch_action request: {error}"
            ))
        })?;
        if !params.is_object() {
            return Err(CallbackError::Transport(anyhow::anyhow!(
                "serialized runtime.dispatch_action request must be an object"
            )));
        }
        Ok((params, inline))
    }

    fn serialize_completed_dedicated_session_termination(
        request: DedicatedSessionCompletedTerminateRequest,
    ) -> Result<Value, CallbackError> {
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize completed dedicated-session terminate request: {error}"
            ))
        })?;
        params["reason"] = json!("completed");
        Ok(params)
    }
}

#[async_trait]
impl RuntimeCallbackAPI for UdsRuntimeClient {
    async fn dispatch_action(
        &self,
        request: DispatchActionRequest,
    ) -> Result<Value, CallbackError> {
        let (mut params, inline) = Self::serialize_dispatch_action_request(request)?;
        self.inject_callback_token(&mut params);
        if inline {
            // An inline dispatch's response arrives only after the leaf
            // settles — legitimately unbounded, and it holds the wire the
            // whole time. Run it on a DEDICATED connection so it neither
            // serializes other callbacks behind the shared connection's
            // mutex nor serializes against sibling inline dispatches on the
            // daemon's per-connection loop (parallel foreach over tools is
            // only parallel if each iteration gets its own connection).
            self.rpc
                .request_dedicated(crate::RUNTIME_DISPATCH_ACTION_METHOD, params, None)
                .await
                .map_err(Self::map_rpc_error)
        } else {
            // A detached fanout spawn is a prompt daemon-side mint: shared
            // connection, default roundtrip bound — a spawn the daemon never
            // answers must surface as an error, not park the connection (and
            // everything queued behind it) forever.
            self.rpc
                .request_with_timeout(
                    crate::RUNTIME_DISPATCH_ACTION_METHOD,
                    params,
                    Some(crate::daemon_rpc::DEFAULT_RPC_TIMEOUT),
                )
                .await
                .map_err(Self::map_rpc_error)
        }
    }

    async fn attach_process(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.attach_process", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn reach_test_phase_cut(
        &self,
        thread_id: &str,
        phase: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "phase": phase});
        self.inject_callback_token(&mut params);
        // A successful test gate intentionally never responds: the parent
        // observes its inherited channel and SIGKILLs the daemon. A dedicated
        // unbounded connection prevents the shared callback lane from being
        // occupied while the runtime is parked at the crash boundary.
        self.rpc
            .request_dedicated("runtime.test_phase_cut", params, None)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn start_dedicated_session(
        &self,
        request: DedicatedSessionStartRequest,
    ) -> Result<Value, CallbackError> {
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize dedicated-session start request: {error}"
            ))
        })?;
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.start_dedicated_session", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn dedicated_session_status(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.dedicated_session_status", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn wait_dedicated_session(
        &self,
        request: crate::callback::DedicatedSessionWaitRequest,
    ) -> Result<Value, CallbackError> {
        let server_wait = lillux::time::Duration::from_millis(request.timeout_ms);
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize dedicated-session wait request: {error}"
            ))
        })?;
        self.inject_callback_token(&mut params);
        // This is a bounded long-poll, not an ordinary control-plane RPC. It
        // must not occupy the shared callback connection, and its transport
        // deadline must extend beyond the server-side wait (which is allowed
        // to be longer than DEFAULT_RPC_TIMEOUT). The additional default RPC
        // bound still turns a daemon that fails to answer after the admitted
        // wait expires into an attributable transport failure.
        self.rpc
            .request_dedicated(
                "runtime.wait_dedicated_session",
                params,
                Some(server_wait.saturating_add(crate::daemon_rpc::DEFAULT_RPC_TIMEOUT)),
            )
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn dedicated_session_command(
        &self,
        request: DedicatedSessionCommandRequest,
    ) -> Result<Value, CallbackError> {
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize dedicated-session command request: {error}"
            ))
        })?;
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.dedicated_session_command", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn dedicated_session_command_observation(
        &self,
        request: DedicatedSessionCommandObservationRequest,
    ) -> Result<Value, CallbackError> {
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize dedicated-session command observation request: {error}"
            ))
        })?;
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.dedicated_session_command_observation", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn terminate_dedicated_session(
        &self,
        request: DedicatedSessionTerminateRequest,
    ) -> Result<Value, CallbackError> {
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize dedicated-session terminate request: {error}"
            ))
        })?;
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.terminate_dedicated_session", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn terminate_completed_dedicated_session(
        &self,
        request: DedicatedSessionCompletedTerminateRequest,
    ) -> Result<Value, CallbackError> {
        let mut params = Self::serialize_completed_dedicated_session_termination(request)?;
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.terminate_dedicated_session", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn mark_running(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.mark_running", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn finalize_thread(
        &self,
        thread_id: &str,
        completion: TerminalCompletion,
    ) -> Result<Value, CallbackError> {
        // Serialize the whole typed completion so wire and struct can't drift — a
        // hand-listed set previously dropped `outputs`/`warnings`, losing a follow
        // child's structured return. The daemon deserializes this back into
        // RuntimeFinalizeParams.
        let mut params = serde_json::to_value(&completion)
            .map_err(|e| CallbackError::Transport(anyhow::anyhow!("serialize completion: {e}")))?;
        params["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.finalize_thread", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn get_thread(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.get_thread", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn get_delegate(&self, child_thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"child_thread_id": child_thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.get_delegate", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn request_input(&self, thread_id: &str, request: Value) -> Result<Value, CallbackError> {
        let mut params = request;
        if !params.is_object() {
            return Err(CallbackError::Transport(anyhow::anyhow!(
                "runtime.request_input request must be a JSON object"
            )));
        }
        params["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.request_input", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn request_continuation(
        &self,
        thread_id: &str,
        log_reason: Option<&str>,
        completion: crate::callback::TerminalCompletion,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "reason": log_reason,
            "completion": completion,
        });
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.request_continuation", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn spawn_follow_child(
        &self,
        request: crate::callback::SpawnFollowChildRequest,
    ) -> Result<Value, CallbackError> {
        // Serialize the whole typed request so wire and struct can't drift; the
        // daemon deserializes it back (plus the injected tokens) server-side.
        let mut params = serde_json::to_value(&request).map_err(|e| {
            CallbackError::Transport(anyhow::anyhow!("serialize spawn_follow_child: {e}"))
        })?;
        self.inject_callback_token(&mut params);
        // This is the graph's suspend/continue commit, not a prompt callback.
        // The daemon may need to seal and admit a bounded cohort before it can
        // durably create the parent successor and acknowledge the handoff. A
        // transport timeout after child-root mutation would let the graph fail
        // its parent while the daemon continues publishing the cohort. Wait on
        // a dedicated connection for the authoritative result instead; daemon
        // death still closes the socket, and admitted execution/cancellation
        // policy remains the actual bound.
        self.rpc
            .request_authoritative_handoff("runtime.spawn_follow_child", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn append_event(
        &self,
        thread_id: &str,
        event_type: &str,
        payload: Value,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "event": {
                "event_type": event_type,
                "payload": payload,
            }
        });
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.append_event", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn append_events(
        &self,
        thread_id: &str,
        events: Vec<Value>,
        options: EventAppendOptions,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "events": events});
        if let Some(object) = params.as_object_mut() {
            object.extend(options.wire_fields());
        }
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.append_events", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn replay_events(&self, mut params: Value) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.replay_events", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn read_attachment(
        &self,
        thread_id: &str,
        attachment: &str,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id, "attachment": attachment});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.read_attachment", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_prepare(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_prepare", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_mark_issued(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_mark_issued", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_settle(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_settle", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_release_unissued(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_release_unissued", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_get(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_get", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_local_stream_start(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_local_stream_start", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_local_stream_next(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_local_stream_next", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn provider_attempt_local_stream_control(
        &self,
        _thread_id: &str,
        mut params: Value,
    ) -> Result<Value, CallbackError> {
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.provider_attempt_local_stream_control", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn bundle_events_append(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.bundle_events_append", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn bundle_events_read_chain(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.bundle_events_read_chain", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn bundle_events_scan(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.bundle_events_scan", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn bundle_events_materialize_attachment(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.bundle_events_materialize_attachment", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn vault_put(&self, thread_id: &str, mut request: Value) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.vault_put", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn vault_get(&self, thread_id: &str, mut request: Value) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.vault_get", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn vault_delete(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.vault_delete", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn vault_list(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        request["thread_id"] = json!(thread_id);
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.vault_list", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn author_item(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        let map = request.as_object_mut().ok_or_else(|| {
            CallbackError::Transport(anyhow::anyhow!(
                "runtime.author_item request must be a JSON object"
            ))
        })?;
        map.insert("thread_id".to_string(), json!(thread_id));
        self.inject_callback_token(&mut request);
        self.rpc
            .request("runtime.author_item", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn project_snapshot(
        &self,
        thread_id: &str,
        mut request: Value,
    ) -> Result<Value, CallbackError> {
        let map = request.as_object_mut().ok_or_else(|| {
            CallbackError::Transport(anyhow::anyhow!(
                "runtime.project_snapshot request must be a JSON object"
            ))
        })?;
        map.insert("thread_id".to_string(), json!(thread_id));
        self.inject_callback_token(&mut request);
        // A snapshot of a large export outlasts the default transport bound
        // and still completes daemon-side: no client timer, or the caller is
        // told it failed while the head is written.
        self.rpc
            .request_long_running("runtime.project_snapshot", request)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn claim_commands(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.claim_commands", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn complete_command(
        &self,
        thread_id: &str,
        command_id: i64,
        status: &str,
        result: Value,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({
            "thread_id": thread_id,
            "command_id": command_id,
            "status": status,
            "result": result,
        });
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.complete_command", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn publish_artifact(
        &self,
        thread_id: &str,
        artifact: Value,
    ) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        if let Some(obj) = artifact.as_object() {
            for (k, v) in obj {
                params[k] = v.clone();
            }
        }
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.publish_artifact", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn publish_state_anchor(
        &self,
        thread_id: &str,
        request: Value,
    ) -> Result<Value, CallbackError> {
        let mut params = request;
        let Some(object) = params.as_object_mut() else {
            return Err(CallbackError::Transport(anyhow::anyhow!(
                "publish_state_anchor request must be an object"
            )));
        };
        object.insert("thread_id".to_string(), json!(thread_id));
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.publish_state_anchor", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn publish_project_observation(
        &self,
        request: crate::ProjectObservationPublishParams,
    ) -> Result<Value, CallbackError> {
        let mut params = serde_json::to_value(request).map_err(|error| {
            CallbackError::Transport(anyhow::anyhow!(
                "serialize publish_project_observation request: {error}"
            ))
        })?;
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.publish_project_observation", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn get_facets(&self, thread_id: &str) -> Result<Value, CallbackError> {
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.get_facets", params)
            .await
            .map_err(Self::map_rpc_error)
    }

    async fn poll_input(&self, thread_id: &str) -> Result<Value, CallbackError> {
        // `inject_callback_token` adds BOTH the callback token and the
        // thread_auth_token — the daemon's poll_input branch requires both.
        let mut params = json!({"thread_id": thread_id});
        self.inject_callback_token(&mut params);
        self.rpc
            .request("runtime.poll_input", params)
            .await
            .map_err(Self::map_rpc_error)
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn consumer_callback_expiry_refuses_before_connection() {
        let client = super::UdsRuntimeClient::new(
            std::path::PathBuf::from("/nonexistent/consumer-test.sock"),
            "callback-test".into(),
            "thread-test".into(),
        );
        let result = client
            .consumer_callback_until(
                "runtime.consumer_verification_start",
                serde_json::json!({}),
                lillux::time::MonotonicDeadline::after(lillux::time::Duration::ZERO),
            )
            .await;
        assert!(matches!(result, Err(super::CallbackError::Transport(error))
            if error.to_string().contains("no response") && error.to_string().contains("0s")));
    }

    use super::*;

    #[tokio::test]
    async fn transcript_chunk_uses_protected_observation_with_exact_selection() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("callback.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let frame = crate::framing::recv_frame(&mut stream).await.unwrap();
            let request: Value = rmp_serde::from_slice(&frame).unwrap();
            assert_eq!(request["method"], "runtime.consumer_verification_observe");
            assert_eq!(
                request["params"],
                json!({
                    "thread_id":"T-runtime", "qualification_operation_id":"qualification",
                    "coordinate":{"accepted_root_id":"T-runtime"},
                    "transcript_chunk":{"manifest_hash":"a".repeat(64),"chunk_index":3},
                    "callback_token":"callback-test", "thread_auth_token":"thread-test",
                })
            );
            let response = rmp_serde::to_vec_named(&json!({
                "request_id":request["request_id"], "result":{"status":"transcript_chunk"},
            }))
            .unwrap();
            crate::framing::send_frame(&mut stream, &response)
                .await
                .unwrap();
        });
        let client = UdsRuntimeClient::new(socket, "callback-test".into(), "thread-test".into());
        let result = client
            .consumer_verification_transcript_chunk(
                "T-runtime",
                "qualification",
                json!({"accepted_root_id":"T-runtime"}),
                json!({"manifest_hash":"a".repeat(64), "chunk_index":3}),
                lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(5)),
            )
            .await
            .unwrap();
        assert_eq!(result, json!({"status":"transcript_chunk"}));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn attachment_wire_has_thread_authority_and_no_process_claim() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("callback.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let frame = crate::framing::recv_frame(&mut stream).await.unwrap();
            let request: Value = rmp_serde::from_slice(&frame).unwrap();
            assert_eq!(request["method"], "runtime.attach_process");
            assert_eq!(
                request["params"],
                json!({
                    "thread_id":"T-runtime", "callback_token":"callback-test",
                    "thread_auth_token":"thread-test",
                })
            );
            let response = rmp_serde::to_vec_named(&json!({
                "request_id":request["request_id"], "result":{"attached":true},
            }))
            .unwrap();
            crate::framing::send_frame(&mut stream, &response)
                .await
                .unwrap();
        });
        let client = UdsRuntimeClient::new(socket, "callback-test".into(), "thread-test".into());
        assert_eq!(
            client.attach_process("T-runtime").await.unwrap(),
            json!({"attached":true})
        );
        server.await.unwrap();
    }

    #[test]
    fn from_env_returns_error_without_token() {
        let result = UdsRuntimeClient::from_environment(
            std::path::PathBuf::from("/tmp/test"),
            None,
            Some("thread-token".to_string()),
        );
        assert!(
            result.is_err(),
            "from_env() should fail when RYEOSD_CALLBACK_TOKEN is not set"
        );
    }

    #[test]
    fn new_accepts_token() {
        let client = UdsRuntimeClient::new(
            std::path::PathBuf::from("/tmp/test"),
            "my-token".to_string(),
            "my-tat".to_string(),
        );
        assert_eq!(client.callback_token, "my-token");
        assert_eq!(client.thread_auth_token, "my-tat");
    }

    #[test]
    fn inject_callback_token_adds_token() {
        let client = UdsRuntimeClient::new(
            std::path::PathBuf::from("/tmp/test"),
            "cbt-test123".to_string(),
            "tat-test456".to_string(),
        );
        let mut params = json!({"thread_id": "T-1"});
        client.inject_callback_token(&mut params);
        assert_eq!(params["callback_token"], "cbt-test123");
        assert_eq!(params["thread_auth_token"], "tat-test456");
    }

    #[test]
    fn inject_callback_token_skips_if_empty() {
        let client = UdsRuntimeClient::new(
            std::path::PathBuf::from("/tmp/test"),
            String::new(),
            String::new(),
        );
        let mut params = json!({"thread_id": "T-1"});
        client.inject_callback_token(&mut params);
        assert!(params.get("callback_token").is_none());
        assert!(params.get("thread_auth_token").is_none());
    }

    #[test]
    fn completed_dedicated_session_termination_has_one_fenced_wire_shape() {
        let fence = HostedCommandCompletionFence {
            placement_thread_id: "T-worker".to_string(),
            admitted_capsule_hash: "a".repeat(64),
            worker_boot_epoch: 4,
            command_sequence: 2,
            request_digest: "b".repeat(64),
            turn_id: "turn-9".to_string(),
            completion_operation_id: "c".repeat(64),
        };
        let params = UdsRuntimeClient::serialize_completed_dedicated_session_termination(
            DedicatedSessionCompletedTerminateRequest {
                thread_id: "T-worker".to_string(),
                completion: fence.clone(),
            },
        )
        .unwrap();

        assert_eq!(params["thread_id"], "T-worker");
        assert_eq!(params["reason"], "completed");
        assert_eq!(params["completion"], serde_json::to_value(fence).unwrap());
    }

    #[test]
    fn dispatch_action_serializes_typed_hook_identity() {
        let identity = HookDispatchIdentity {
            occurrence: HookDispatchOccurrence::new(
                "graph",
                "graph_step_completed",
                "graph:test/workflow",
                "a".repeat(64),
                "b".repeat(64),
            )
            .with_text_coordinate("graph_run_id", "graph-run-7")
            .with_counter_coordinate("step", 4)
            .with_text_coordinate("node", "audit-node"),
            hook_id: "audit".to_string(),
            layer: crate::hooks_loader::HookLayer::Infrastructure,
            result_mode: crate::hooks_loader::HookResultMode::Observation,
            context_contract: ryeos_engine::hooks::HookContextContract {
                schema: ryeos_engine::hooks::HOOK_CONTEXT_SCHEMA.to_string(),
                allowed_roots: std::collections::BTreeSet::from(["state".to_string()]),
            },
            context_hash: "sha256-context".to_string(),
        };
        let request = DispatchActionRequest {
            thread_id: "T-1".to_string(),
            action: ActionPayload {
                product_selections: Vec::new(),
                operation_id: None,
                item_id: "tool:test/audit".to_string(),
                ref_bindings: std::collections::BTreeMap::new(),
                params: json!({}),
                thread: "inline".to_string(),
                call: None,
                facets: None,
                launch_window: None,
            },
            hook_dispatch: Some(identity.clone()),
            effect_dispatch: None,
        };

        let (params, inline) =
            UdsRuntimeClient::serialize_dispatch_action_request(request).unwrap();
        assert!(inline);
        assert_eq!(
            params["hook_dispatch"],
            serde_json::to_value(identity).unwrap()
        );
    }

    #[test]
    fn dispatch_action_retains_operation_id_for_regular_actions() {
        let request = DispatchActionRequest {
            thread_id: "T-1".to_string(),
            action: ActionPayload {
                product_selections: Vec::new(),
                operation_id: Some("1".repeat(64)),
                item_id: "tool:test/noop".to_string(),
                ref_bindings: std::collections::BTreeMap::new(),
                params: json!({}),
                thread: "inline".to_string(),
                call: None,
                facets: None,
                launch_window: None,
            },
            hook_dispatch: None,
            effect_dispatch: None,
        };

        let (params, _) = UdsRuntimeClient::serialize_dispatch_action_request(request).unwrap();
        assert!(params.get("hook_dispatch").is_none());
        assert_eq!(params["action"]["operation_id"], "1".repeat(64));
    }

    #[test]
    fn dispatch_action_rejects_missing_uppercase_and_hook_operation_ids() {
        let regular = |operation_id| DispatchActionRequest {
            thread_id: "T-1".to_string(),
            action: ActionPayload {
                operation_id,
                product_selections: Vec::new(),
                item_id: "tool:test/noop".to_string(),
                ref_bindings: std::collections::BTreeMap::new(),
                params: json!({}),
                thread: "inline".to_string(),
                call: None,
                facets: None,
                launch_window: None,
            },
            hook_dispatch: None,
            effect_dispatch: None,
        };
        for request in [regular(None), regular(Some("A".repeat(64)))] {
            let error = UdsRuntimeClient::serialize_dispatch_action_request(request).unwrap_err();
            assert!(error.to_string().contains("operation_id"), "{error}");
        }

        let mut hook = regular(Some("1".repeat(64)));
        hook.hook_dispatch = Some(HookDispatchIdentity {
            occurrence: HookDispatchOccurrence::new(
                "graph",
                "graph_step_completed",
                "graph:test/workflow",
                "a".repeat(64),
                "b".repeat(64),
            ),
            hook_id: "audit".to_string(),
            layer: crate::hooks_loader::HookLayer::Infrastructure,
            result_mode: crate::hooks_loader::HookResultMode::Observation,
            context_contract: ryeos_engine::hooks::HookContextContract {
                schema: ryeos_engine::hooks::HOOK_CONTEXT_SCHEMA.to_string(),
                allowed_roots: std::collections::BTreeSet::new(),
            },
            context_hash: "c".repeat(64),
        });
        let error = UdsRuntimeClient::serialize_dispatch_action_request(hook).unwrap_err();
        assert!(
            error.to_string().contains("hook callback action"),
            "{error}"
        );
    }
}
