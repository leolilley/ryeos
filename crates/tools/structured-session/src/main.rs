use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use lillux::time::{Duration, MonotonicDeadline};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

mod configuration_absence;
#[cfg(test)]
mod replay_tests;
mod workload_client_broker;

const WIRE_PROTOCOL: &str = "ryeos.structured-session";
const WIRE_VERSION: u32 = 2;
const OBSERVATION_ACK_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_APP_SERVER_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_EVENTS: usize = 4_096;
const MAX_PENDING_SERVER_REQUESTS: usize = 128;
/// Expired approvals whose expiry RyeOS has not yet acknowledged are never
/// forgotten. Each one has an unacknowledged expiry event, so they are bounded
/// by the event queue plus one in-flight observation batch of at most 128
/// events. Exceeding this is a broken invariant and fails the session.
const MAX_UNACKNOWLEDGED_EXPIRED_SERVER_REQUESTS: usize = MAX_EVENTS + 128;
/// HTTP routes and server-request replies share this finite executor.  A
/// provider cannot turn a backlog of long requests into unbounded bridge
/// threads, while several workers preserve full-duplex event handling.
const HTTP_REQUEST_WORKERS: usize = 4;
const HTTP_REQUEST_QUEUE_CAPACITY: usize = 16;
const APPROVAL_TTL: Duration = Duration::from_secs(15 * 60);
/// A recorded server-request decision must be delivered promptly or fail the
/// session. It must not occupy one of the long-running route workers for the
/// general turn deadline.
const SERVER_REQUEST_REPLY_TIMEOUT: Duration = Duration::from_secs(30);
// A route that is gated by an admitted server request must remain alive long
// enough for that request to expire and send its fail-closed upstream reply.
// The enclosing persistent-session contract admits a one-hour request bound.
const ROUTE_CALL_TIMEOUT: Duration = Duration::from_secs(16 * 60);
// Local best-effort cooperation only; the daemon retains the authoritative
// enclosing-lifetime cleanup budget and escalation policy.
const BRIDGE_EXIT_GRACE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FrameKind {
    Ready,
    Request,
    Control,
    Delta,
    Final,
    Error,
    Cancel,
    ObservationBatch,
    ObservationAck,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    protocol: String,
    version: u32,
    kind: FrameKind,
    request_id: Option<String>,
    body: Option<Value>,
}

/// Owned by the executable entrypoint, never by a protocol mutex or command
/// task. Retained through terminal process exit even when local cleanup times
/// out; ordinary error unwinding must not enter the child's blocking Drop.
#[derive(Default)]
struct BridgeLifecycle {
    process: Option<lillux::SubordinateProcess>,
    diagnostics: Option<lillux::SubordinateDiagnosticDrain>,
    executable_authorities: Vec<lillux::InheritedDescriptorAuthority>,
    broker: Option<workload_client_broker::RunningWorkloadClientBroker>,
}

#[derive(Debug, PartialEq, Eq)]
struct LocalExitObservation {
    child_reaped: bool,
    diagnostic_reader: Option<lillux::SubordinateDiagnosticDrainEnd>,
    diagnostic_reader_absent: bool,
}

impl LocalExitObservation {
    fn settled(&self) -> bool {
        self.child_reaped
            && (self.diagnostic_reader_absent
                || matches!(
                    self.diagnostic_reader,
                    Some(
                        lillux::SubordinateDiagnosticDrainEnd::Eof
                            | lillux::SubordinateDiagnosticDrainEnd::Cancelled
                    )
                ))
    }
}

impl BridgeLifecycle {
    fn process(&mut self) -> Result<&mut lillux::SubordinateProcess> {
        self.process
            .as_mut()
            .ok_or_else(|| anyhow!("structured workload child is absent"))
    }

    /// Local observations only. Neither this result nor bridge exit substitutes
    /// for daemon-owned descendant/writer settlement and candidate freeze.
    fn shutdown_until(&mut self, deadline: MonotonicDeadline) -> LocalExitObservation {
        let child_reaped = match self.process.as_mut() {
            None => true,
            Some(process) => {
                match process.try_exit() {
                    Ok(Some(_)) => true,
                    Ok(None) => {
                        // Keep the exact child even if signaling or waiting
                        // fails. Never authorize escalation through this path.
                        let _ = process
                            .cooperative_termination()
                            .and_then(|signal| signal.request());
                        matches!(process.wait_exact_child_until(deadline), Ok(Some(_)))
                    }
                    Err(_) => false,
                }
            }
        };
        let diagnostic_reader = self
            .diagnostics
            .as_mut()
            .and_then(|drain| drain.cancel_until(deadline));
        LocalExitObservation {
            child_reaped,
            diagnostic_reader,
            diagnostic_reader_absent: self.diagnostics.is_none(),
        }
    }
}

struct StructuredWorkload {
    io: WorkloadIo,
    incoming: Receiver<Result<Value, String>>,
    workload_reader: Option<lillux::task::HostTask<WorkloadReaderExit>>,
    responses: HashMap<String, Value>,
    server_requests: HashMap<String, PendingServerRequest>,
    workload_channel: Option<workload_client_broker::WorkloadClientChannel>,
    workload_invocations: Vec<PendingWorkloadInvocation>,
    expired_server_requests: VecDeque<ExpiredServerRequest>,
    seen_server_request_ids: HashSet<String>,
    /// Digest of the newest delivered reviewable content, by event type and
    /// item, for every event type a server-request rule reviews.
    review_digests: BTreeMap<(String, String), String>,
    events: Arc<Mutex<EventQueue>>,
    pending_controls: Receiver<PendingControl>,
    control_results: SyncSender<WorkloadCommandResult>,
    command_progress: Option<String>,
    active_progress_notifications: Vec<String>,
    early_command_observations: Vec<Value>,
    next_id: u64,
    fatal: Option<String>,
    route_workspace: String,
    workload_home: String,
    ceremony_active: bool,
    bound_session_id: Option<String>,
    held_turn: HeldTurn,
    /// The turn the bridge ended typed `approval_paused` while the worker may
    /// still be running it. Until the worker ends that turn itself, its turn
    /// events are absorbed and no new turn starts.
    paused_turn: Option<RunningTurn>,
    /// A person's late accept of a paused approval, deliverable only in the
    /// first turn after it is armed.
    paused_accept: Option<PausedAccept>,
    profile: StructuredSessionProfile,
    route_set: String,
    allowed_effect_classes: HashSet<RouteEffectClass>,
    schemas: HashMap<String, serde_json::Value>,
    outstanding: HashSet<String>,
    response_bytes: usize,
}

#[derive(Default)]
struct EventQueue {
    events: VecDeque<Value>,
    bytes: usize,
    command_progress: Option<CommandProgressBarrier>,
    /// Observation sequence of the last pushed event. Observation sequences
    /// start at 1 and `take_batch` drains the queue in order with contiguous
    /// sequences, so the n-th pushed event is carried at sequence n.
    pushed_through: u64,
    /// Highest observation sequence RyeOS has durably acknowledged.
    acknowledged_through: u64,
}

struct CommandProgressBarrier {
    request_id: String,
    digest: String,
    acknowledged: bool,
    deadline: MonotonicDeadline,
}

struct PendingControl {
    request_id: String,
    body: Value,
}

struct PendingServerRequest {
    message: Value,
    /// The bridge root the request's templates saw when it arrived, so a
    /// later decision or expiry evaluates against the same context.
    bridge: Value,
    request_digest: String,
    replies: FixedApprovalReplies,
    expires_at: MonotonicDeadline,
}

/// The turn the bridge minted when it admitted a turn-starting route. The
/// worker's own id for the turn, where its wire has one, is recorded beside
/// the minted id and must stay the same while the turn runs.
#[derive(Clone, Debug)]
struct RunningTurn {
    turn_id: String,
    upstream_turn_id: Option<String>,
    /// Whether the turn's start edge has left the bridge as an observation.
    start_observed: bool,
}

impl RunningTurn {
    fn mint() -> Self {
        Self {
            turn_id: mint_turn_id(),
            upstream_turn_id: None,
            start_observed: false,
        }
    }

    /// The bridge root templates read while this turn is held: `starting`
    /// until its start edge has been observed, `running` after, and the
    /// worker's own id for the turn once the worker has reported one.
    fn bridge_root(&self) -> Value {
        let mut root = json!({
            "turn":if self.start_observed { "running" } else { "starting" },
            "turn_id":self.turn_id,
        });
        if let Some(upstream) = &self.upstream_turn_id {
            root["upstream_turn_id"] = Value::String(upstream.clone());
        }
        root
    }
}

/// The turn the bridge holds. It is shared with the session's exit path, so a
/// failing or cancelled session ends the turn even while a command holds the
/// workload.
#[derive(Clone, Default)]
struct HeldTurn(Arc<Mutex<Option<RunningTurn>>>);

impl HeldTurn {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<RunningTurn>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current(&self) -> Option<RunningTurn> {
        self.lock().clone()
    }

    fn hold(&self, turn: RunningTurn) {
        *self.lock() = Some(turn);
    }
}

/// Stable code of a held turn ended because an approval in it expired
/// undecided under a rule whose expiry pauses: the approval is durably paused
/// and the worker was sent the rule's `expire` reply.
const APPROVAL_PAUSED: &str = "approval_paused";
/// Stable code of a held turn ended because its session was cancelled.
const TURN_CANCELLED: &str = "turn_cancelled";
/// Stable code of a held turn ended because its worker failed.
const WORKLOAD_FAILED: &str = "workload_failed";
/// Stable code of a held turn ended by a notification that ends an unstarted
/// turn, before the turn's start edge was observed.
const TURN_ENDED_BEFORE_START: &str = "turn_ended_before_start";
/// Stable code of a held turn ended because the session ended on an error the
/// bridge did not type.
const SESSION_FAILED: &str = "session_failed";
/// The code a held turn ends with when its session closes cleanly before the
/// turn's end edge arrived.
const SESSION_CLOSED_MID_TURN: &str = "session_closed_mid_turn";

/// End the held turn typed: one `turn.failed` event with the minted id and a
/// stable code, carrying the turn's end edge when its start edge already left
/// the bridge. Every end of a held turn other than its profile's end edge goes
/// through here. Best effort on a full queue: the session is already failing.
fn end_held_turn(held: &HeldTurn, events: &Mutex<EventQueue>, code: &str) -> bool {
    let Some(turn) = held.lock().take() else {
        return false;
    };
    let observations = if turn.start_observed {
        vec![json!({
            "kind":"state",
            "expected":"turn_running",
            "next":"idle",
            "completed_turn_id":turn.turn_id,
        })]
    } else {
        Vec::new()
    };
    let event = json!({
        "event_type":"turn.failed",
        "payload":{
            "turn_id":turn.turn_id,
            "upstream_turn_id":turn.upstream_turn_id,
            "code":code,
        },
        "session_observations":observations,
    });
    if let Ok(mut queue) = events.lock() {
        let _ = queue.push(event);
    }
    true
}

/// The stable code a held turn ends with when its session ends on an error:
/// the refusal class when the bridge refused something, otherwise
/// `session_failed`.
fn session_exit_code(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<RefusalClass>()
        .map_or(SESSION_FAILED, |class| class.code())
}

/// The one exit of a running session: whatever ended it, cleanly or not, a
/// held turn ends typed with its minted id.
fn close_session_turn(held: &HeldTurn, events: &Mutex<EventQueue>, outcome: &Result<()>) -> bool {
    let code = match outcome {
        Ok(()) => SESSION_CLOSED_MID_TURN,
        Err(error) => session_exit_code(error),
    };
    end_held_turn(held, events, code)
}

/// A fresh turn id from the operating-system random source, in its one
/// canonical form: `turn-` followed by 32 lowercase hex digits.
fn mint_turn_id() -> String {
    format!(
        "turn-{}",
        hex_encode(&lillux::crypto::generate_random_bytes::<16>())
    )
}

/// The bridge root while no turn is held.
fn idle_bridge_root() -> Value {
    json!({"turn":"idle"})
}

/// The context every worker-message template evaluates against. `message` is
/// the worker's message as received and `bridge` is built by the bridge
/// alone, so nothing a worker sends can reach or replace `/bridge`.
fn template_context(message: Value, bridge: Value) -> Value {
    let mut context = Map::new();
    context.insert("message".to_owned(), message);
    context.insert("bridge".to_owned(), bridge);
    Value::Object(context)
}

/// Whether every predicate holds against the context. Values compare as JSON
/// values, so `"1"` and `1` differ.
fn predicates_hold(predicates: &[ValuePredicate], context: &Value) -> bool {
    predicates
        .iter()
        .all(|predicate| context.pointer(&predicate.pointer) == Some(&predicate.equals))
}

/// Whether a discriminator is a bounded set of predicates over the message.
fn discriminator_reads_the_message(when: &[ValuePredicate]) -> bool {
    when.len() <= 16
        && when.iter().all(|predicate| {
            predicate.pointer.starts_with("/message/") && predicate.pointer.len() <= 1024
        })
}

/// Whether two predicate sets can never both hold: they share a pointer whose
/// required values differ as canonical JSON.
fn predicates_are_disjoint(left: &[ValuePredicate], right: &[ValuePredicate]) -> Result<bool> {
    for one in left {
        for other in right {
            if one.pointer == other.pointer
                && lillux::canonical_json(&one.equals)? != lillux::canonical_json(&other.equals)?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The three replies to one approval request, evaluated once when the request
/// arrived. Delivery sends exactly one of these values.
#[derive(Clone, Debug)]
struct FixedApprovalReplies {
    accept: FixedApprovalReply,
    decline: FixedApprovalReply,
    expire: FixedApprovalReply,
    /// Digest over the three `{reply_digest, worker_option_label,
    /// worker_option_scope}` entries.
    option_set_digest: String,
}

#[derive(Clone, Debug)]
struct FixedApprovalReply {
    reply: Value,
    reply_digest: String,
    worker_option_label: String,
    worker_option_scope: WorkerOptionScope,
}

impl FixedApprovalReplies {
    /// Evaluate every reply of the rule against the arriving request.
    fn at_arrival(rule: &ServerRequestRule, context: &Value) -> Result<Self> {
        let fix = |response: &ApprovalResponse| -> Result<FixedApprovalReply> {
            let reply = evaluate_template(&response.reply, context)?;
            Ok(FixedApprovalReply {
                reply_digest: ryeos_state::objects::canonical_value_digest(&reply)?,
                reply,
                worker_option_label: response.worker_option_label.clone(),
                worker_option_scope: response.worker_option_scope,
            })
        };
        let accept = fix(&rule.responses.accept)?;
        let decline = fix(&rule.responses.decline)?;
        let expire = fix(&rule.responses.expire)?;
        let mut replies = Self {
            accept,
            decline,
            expire,
            option_set_digest: String::new(),
        };
        replies.option_set_digest =
            ryeos_state::objects::canonical_value_digest(&replies.summary())?;
        Ok(replies)
    }

    /// The digests and labels the daemon records; never the reply values.
    fn summary(&self) -> Value {
        let entry = |reply: &FixedApprovalReply| {
            json!({
                "reply_digest":reply.reply_digest,
                "worker_option_label":reply.worker_option_label,
                "worker_option_scope":reply.worker_option_scope.as_str(),
            })
        };
        json!({
            "accept":entry(&self.accept),
            "decline":entry(&self.decline),
            "expire":entry(&self.expire),
        })
    }
}

/// A person's late accept of a paused approval, armed for the first turn that
/// starts after it. Within that turn only, the first server request of the
/// same method whose match digest equals the paused one (and, for a rule with
/// separately delivered review content, whose newest content digest equals
/// what the approver saw) gets the bound accept reply, once. Anything else is
/// a new approval, and an accept unused when that turn ends lapses.
#[derive(Clone, Debug)]
struct PausedAccept {
    approval_id: String,
    /// The digest of the request that paused, which the decision fact names.
    request_digest: String,
    method: String,
    match_digest: String,
    review_digest: Option<String>,
    reply_digest: String,
    worker_option_label: String,
    decision_digest: String,
    /// The first turn minted after the accept was armed.
    turn_id: Option<String>,
}

/// What an approval decision names about the reply it chooses: the option set
/// the decider was shown, and the chosen reply's digest and worker label.
#[derive(Clone, Debug)]
struct ApprovalReplyClaim {
    option_set_digest: String,
    reply_digest: String,
    worker_option_label: String,
    worker_option_scope: WorkerOptionScope,
    /// The digest of the reviewable content the decider was shown, for a
    /// rule that declares where that content is delivered.
    review_digest: Option<String>,
}

struct PendingWorkloadInvocation {
    rpc_id: Value,
    response_schema: String,
    response_template: ValueTemplate,
    delivery: WorkloadInvocationDelivery,
}

enum WorkloadInvocationDelivery {
    AwaitingProgress {
        source: ryeos_runtime::workload_client::WorkloadInvocationSource,
        request: ryeos_runtime::workload_client::WorkloadClientRequestFrame,
    },
    Submitted(Receiver<ryeos_runtime::workload_client::WorkloadClientResponseFrame>),
}

/// The admitted workload transport. Stdio exchanges line-delimited
/// JSON-RPC over the child's pipes; HTTP runs a loopback server owned by
/// the child, discovered from its stdout listening line, with requests and
/// server-sent events carrying the same message envelopes.
enum WorkloadIo {
    Stdio(lillux::SubordinateProcessInput),
    Http(HttpWorkload),
}

#[derive(Debug)]
enum WorkloadReaderExit {
    ReceiverClosed,
    OutputClosed,
    OutputLimitExceeded,
    OutputReadFailed,
    Panicked,
}

struct HttpWorkload {
    base_url: String,
    client: reqwest::blocking::Client,
    server_request_client: reqwest::blocking::Client,
    authorization: String,
    ignored_notification_projection: HttpEventProjection,
    requests: SyncSender<HttpRequest>,
}

/// One admitted loopback exchange. A route request settles through the normal
/// id-correlated incoming stream; a reply failure is fatal because RyeOS can
/// no longer establish the decision it recorded for the upstream workload.
struct HttpRequest {
    client: reqwest::blocking::Client,
    url: String,
    method: String,
    authorization: String,
    body: Value,
    id: Option<Value>,
}

struct ExpiredServerRequest {
    id: String,
    request_digest: String,
    /// Observation sequence of this request's `approval.expired` event.
    event_sequence: u64,
}

struct PendingObservationBatch {
    through_sequence: u64,
    digest: String,
    deadline: MonotonicDeadline,
}

#[derive(Debug)]
enum WorkloadCommandOutput {
    Delta(Value),
    Final(Value),
}
type WorkloadCommandResult = (String, std::result::Result<WorkloadCommandOutput, String>);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredSessionProfile {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    external_candidate:
        Option<ryeos_state::external_execution::admission::ExternalCandidateRequirement>,
    schema_version: u32,
    transport: ProfileTransport,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    http_sse: Option<HttpSseCredentials>,
    configuration_authority: ConfigurationAuthority,
    workload_realization_id: String,
    workload_executable: String,
    workload_args: Vec<String>,
    workload_home_env: String,
    required_process_environment: Vec<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    workload_client: Option<StructuredSessionWorkloadClient>,
    baseline_config: String,
    baseline_destination: String,
    auxiliary_configs: Vec<ryeos_state::objects::SessionConfigurationFile>,
    runtime_configs: Vec<ryeos_state::objects::SessionRuntimeConfigurationFile>,
    configuration_absence: ryeos_state::objects::ConfigurationAbsence,
    portable_state: Option<ryeos_state::objects::PortableSessionStateContract>,
    credential_subject: Option<ryeos_state::objects::CredentialSubjectProjectionContract>,
    /// Placement requirements the admission compiler already checked. The
    /// bridge runs after placement was admitted, so it carries them unread.
    #[serde(default, rename = "requires")]
    _requires: Option<Value>,
    initialization: Vec<InitializationStep>,
    recovery: Option<RecoveryRule>,
    route_sets: BTreeMap<String, Vec<String>>,
    routes: Vec<RouteRule>,
    notifications: Vec<NotificationRule>,
    #[serde(default)]
    ignored_notifications: Vec<IgnoredNotification>,
    server_requests: Vec<ServerRequestRule>,
}

/// The workload transport selected by the admitted profile. The set mirrors
/// the admission compiler exactly; the bridge never discovers a transport.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
enum ProfileTransport {
    #[serde(rename = "stdio_jsonrpc")]
    StdioJsonRpc,
    #[serde(rename = "http_sse")]
    HttpSse,
}

/// Environment names through which the bridge supplies per-boot HTTP basic
/// authentication to the workload server. The bridge generates both values;
/// the profile supplies only the names, so no workload-specific spelling
/// lives in this bridge.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpSseCredentials {
    username_env: String,
    password_env: String,
    #[serde(default)]
    seed_path_env: Option<String>,
    listener_stdout_prefix: String,
    readiness_path: String,
    readiness_schema: String,
    event_path: String,
    event_type_pointer: String,
    event_properties_pointer: String,
    ignored_notification_projection: HttpEventProjection,
}

/// Exact signed representation for schemas applied to ignored HTTP/SSE
/// notifications. Normal notification and server-request rules always use
/// the signed properties projection, because their templates are evaluated
/// against `message.params`.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum HttpEventProjection {
    Envelope,
    Properties,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredSessionWorkloadClient {
    #[serde(deserialize_with = "deserialize_required_nullable")]
    cli_endpoint_env: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    structured_session:
        Option<ryeos_engine::structured_session_profile::StructuredSessionInvocationMapping>,
}

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Mechanical source of workload configuration authority. Immutable argv is
/// retained in the signed profile, verified by its admitted digest, and
/// supplied by the bridge itself; the same-UID workload cannot rewrite it.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ConfigurationAuthority {
    ImmutableArgv,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitializationStep {
    method: String,
    effect_class: RouteEffectClass,
    params: Value,
    response_schema: Option<String>,
    notification: Option<String>,
    /// Version the workload's initialize response must report. Absent means
    /// the response version is not checked.
    #[serde(default)]
    expected_server_version: Option<String>,
}

/// Refuse a workload whose initialize response reports a version other than
/// the pinned one. The version reported by the workload is the first
/// `<originator>/<version>` token of `userAgent`. It is a drift guard against
/// a wrong or stale install, never evidence of binary identity; the
/// activation sha256 pins are that evidence.
fn check_server_version(pinned: &str, result: &Value) -> Result<()> {
    let agent = result
        .get("userAgent")
        .and_then(Value::as_str)
        .unwrap_or("");
    let found = agent
        .split_whitespace()
        .next()
        .and_then(|token| token.rsplit_once('/'))
        .map(|(_, version)| version)
        .filter(|version| !version.is_empty());
    match found {
        None => {
            let raw: String = agent
                .chars()
                .filter(|c| !c.is_control())
                .take(120)
                .collect();
            bail!(
                "structured-session workload did not report a version in its initialize userAgent (`{raw}`); the pinned version is `{pinned}`"
            );
        }
        Some(found) if found != pinned => bail!(
            "structured-session workload reported app-server version `{found}` but the pinned version is `{pinned}`; profiles and activations are signed data: update the profile pin and activation together, re-sign them, and re-derive bindings"
        ),
        Some(_) => Ok(()),
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRule {
    id: String,
    method: String,
    #[serde(default)]
    audience: RouteAudience,
    effect_class: RouteEffectClass,
    request_schema: String,
    response_schema: String,
    #[serde(default)]
    fixed_params: BTreeMap<String, Value>,
    #[serde(default)]
    workspace_fields: Vec<String>,
    #[serde(default)]
    forbidden_non_null_fields: Vec<String>,
    #[serde(default)]
    forbidden_fields: Vec<String>,
    #[serde(default)]
    response_predicates: Vec<ValuePredicate>,
    #[serde(default)]
    observations: Vec<ObservationRule>,
    result_retention: ResultRetention,
    #[serde(default)]
    ceremony: Option<CeremonyAction>,
    #[serde(default)]
    session_binding: Option<SessionBindingRule>,
    #[serde(default)]
    post_success_routes: Vec<String>,
    #[serde(default)]
    progress_notifications: Vec<String>,
    #[serde(default)]
    http_method: Option<String>,
    #[serde(default)]
    http_path: Option<String>,
    #[serde(default)]
    http_body_schema: Option<String>,
    #[serde(default)]
    http_path_parameters: BTreeMap<String, HttpPathParameter>,
    /// Admitting this route while no turn runs starts a turn: the bridge mints
    /// the turn's id before the request goes upstream and refuses another
    /// turn-starting route until that turn ends.
    #[serde(default)]
    turn_start: bool,
    #[serde(default)]
    current_turn: Option<CurrentTurnRule>,
    /// Where a RyeOS fact goes in this turn-starting route's upstream request,
    /// and how the profile shapes it.
    #[serde(default)]
    ryeos_input: Option<RyeosInputRule>,
}

/// A RyeOS fact a turn-starting route places in its upstream request: the
/// value `template` yields over a context whose only root is `/ryeos`, which
/// the bridge builds alone, is written at `pointer` in the request params. A
/// pointer ending in `/-` appends to the array its parent names; any other
/// pointer names an object member the caller must not supply. The fact is
/// structured data the bridge holds, never text built from a worker's
/// message or from the caller's payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RyeosInputRule {
    pointer: String,
    template: ValueTemplate,
}

/// A request field that names the current turn. The caller names the turn by
/// the id the bridge minted; the bridge refuses any other id and sends the
/// worker the bridge value `send` points at, usually the worker's own id.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentTurnRule {
    request_field: String,
    send: String,
}

/// One notification the profile accepts and records nowhere. With `when`,
/// only messages of the method whose predicates all hold are ignored.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IgnoredNotification {
    method: String,
    schema: String,
    #[serde(default)]
    when: Vec<ValuePredicate>,
}

/// Signed source of one HTTP path segment.  The bridge never treats a path
/// template as permission to smuggle arbitrary request JSON into addressing.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpPathParameter {
    source: HttpPathParameterSource,
    #[serde(default)]
    field: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum HttpPathParameterSource {
    Input,
    BoundSession,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionBindingRule {
    action: SessionBindingAction,
    request_field: Option<String>,
    response_pointer: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRule {
    resume_route: String,
    inspect_route: String,
    route_sets: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum SessionBindingAction {
    BindNew,
    BindExpected,
    Require,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RouteAudience {
    #[default]
    Public,
    Runtime,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CeremonyAction {
    Start,
    Clear,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
enum RouteEffectClass {
    PureRead,
    SessionMutation,
    ExternalEffect,
    CredentialRead,
    CredentialWrite,
    CredentialDelete,
}

impl RouteEffectClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::PureRead => "pure_read",
            Self::SessionMutation => "session_mutation",
            Self::ExternalEffect => "external_effect",
            Self::CredentialRead => "credential_read",
            Self::CredentialWrite => "credential_write",
            Self::CredentialDelete => "credential_delete",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResultRetention {
    Ephemeral,
    Durable,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationRule {
    method: String,
    /// Predicates over the message that select this rule among the rules for
    /// the same method. Exactly one rule for a method may hold for any
    /// message; the loader proves every pair disjoint.
    #[serde(default)]
    when: Vec<ValuePredicate>,
    schema: String,
    upstream_session_pointer: Option<String>,
    /// This notification ends a held turn whose start edge has not been
    /// observed: the turn ends typed, `turn_ended_before_start`.
    #[serde(default)]
    ends_unstarted_turn: bool,
    event_type: String,
    durable: bool,
    payload: ValueTemplate,
    #[serde(default)]
    observations: Vec<ObservationRule>,
    #[serde(default)]
    ceremony_clear: bool,
    /// Marks the notification whose durable payload is the execution's
    /// result. The pushed event carries the marker so the daemon can read the
    /// result back from the retained observation batch.
    #[serde(default)]
    result: bool,
    /// Where the result payload reports usage. The daemon applies it when
    /// settling the execution; the bridge only accepts the field.
    #[serde(default)]
    #[allow(dead_code)]
    result_cost: Option<serde_json::Value>,
    /// Which result value marks a failed turn. The daemon applies it when
    /// settling the execution; the bridge only accepts the field.
    #[serde(default)]
    #[allow(dead_code)]
    result_status: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerRequestRule {
    method: String,
    schema: String,
    operation_class: String,
    correlation: ServerRequestCorrelation,
    responses: ApprovalResponses,
    #[serde(default)]
    deny_only: bool,
    #[serde(default)]
    permission_delta_fields: Vec<String>,
    #[serde(default)]
    required_review_fields: Vec<String>,
    #[serde(default)]
    reply_http_path: Option<String>,
    /// JSON pointers into a reply where the worker's grant lives. A rule may
    /// declare a `turn` option only when every reply is empty at each of them.
    #[serde(default)]
    grant_pointers: Vec<String>,
    /// Where the content a person reviews before accepting this request is
    /// delivered. Absent, the request carries everything reviewable itself.
    #[serde(default)]
    review_content: Option<ReviewContent>,
    /// What the bridge does when the approval expires undecided.
    #[serde(default)]
    on_expiry: ExpiryAction,
    /// How long a paused approval may wait for a decision.
    #[serde(default)]
    pause_lifetime_seconds: Option<u64>,
    /// The transport fields removed from a request before its re-request
    /// match digest is taken.
    #[serde(default)]
    match_exclude_pointers: Vec<String>,
    display: ValueTemplate,
}

/// What a rule does when its approval expires undecided. Both send the
/// rule's `expire` reply, so the worker never waits on RyeOS; `pause` also
/// keeps the approval durably paused and ends the turn typed.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ExpiryAction {
    #[default]
    ExpireReply,
    Pause,
}

/// Where a request's reviewable content is delivered: the newest durable
/// event of `event_type` whose payload names, at `event_item_pointer`, the
/// item the request names at `item_pointer`. The content is the value at
/// `content_pointer` in that event's payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewContent {
    event_type: String,
    item_pointer: String,
    event_item_pointer: String,
    content_pointer: String,
}

/// Refuse a review-content declaration whose pointers are not bounded JSON
/// pointers, or whose event type is not a durable notification of the same
/// profile.
fn validate_review_content(
    review: &ReviewContent,
    notifications: &[NotificationRule],
) -> Result<()> {
    for pointer in [
        &review.item_pointer,
        &review.event_item_pointer,
        &review.content_pointer,
    ] {
        if !pointer.starts_with('/') || pointer.len() > 512 {
            bail!("structured-session review content pointers must be bounded JSON pointers");
        }
    }
    if !notifications
        .iter()
        .any(|notification| notification.durable && notification.event_type == review.event_type)
    {
        bail!(
            "structured-session review content names event type `{}`, which no durable \
             notification of the profile emits",
            review.event_type
        );
    }
    Ok(())
}

/// The item a request names for its reviewable content.
fn review_item(review: &ReviewContent, context: &Value) -> Option<String> {
    context
        .pointer(&review.item_pointer)
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty() && item.len() <= 256)
        .map(str::to_owned)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerRequestCorrelation {
    upstream_session_pointer: String,
    operation_pointer: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalResponses {
    accept: ApprovalResponse,
    decline: ApprovalResponse,
    expire: ApprovalResponse,
}

/// One fixed reply to a worker's approval request: the reply value, the
/// worker's own name for that option, and how far the option reaches. The
/// label is recorded beside RyeOS's own decision, never used as RyeOS's word.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalResponse {
    reply: ValueTemplate,
    worker_option_label: String,
    worker_option_scope: WorkerOptionScope,
}

/// How far a worker option reaches. `once` answers this one request; `turn`
/// may stand until the current turn ends, and is admitted only where no reply
/// of the rule can grant anything. An option that would reach past the turn
/// ("always", "for this session") is not a decision RyeOS records.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum WorkerOptionScope {
    Once,
    Turn,
}

impl WorkerOptionScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Turn => "turn",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "once" => Some(Self::Once),
            "turn" => Some(Self::Turn),
            _ => None,
        }
    }
}

const MAX_GRANT_POINTERS: usize = 16;

/// Whether a reply value grants nothing at one place: absent, null, an empty
/// string, array or object, or an object whose every member grants nothing.
fn grants_nothing(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.is_empty(),
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(members)) => members.values().all(|member| grants_nothing(Some(member))),
        Some(Value::Bool(_) | Value::Number(_)) => false,
    }
}

/// Refuse a rule that declares a `turn` option unless no reply of it can grant
/// anything: the rule is deny-only, declares where grants live, and each of
/// its three replies is a literal that is empty at every grant pointer.
fn validate_turn_scope(rule: &ServerRequestRule) -> Result<()> {
    if rule.grant_pointers.len() > MAX_GRANT_POINTERS
        || rule
            .grant_pointers
            .iter()
            .any(|pointer| !pointer.starts_with('/') || pointer.len() > 512)
    {
        bail!("structured-session grant pointers must be bounded JSON pointers");
    }
    let responses = [
        &rule.responses.accept,
        &rule.responses.decline,
        &rule.responses.expire,
    ];
    if !responses
        .iter()
        .any(|response| response.worker_option_scope == WorkerOptionScope::Turn)
    {
        return Ok(());
    }
    if !rule.deny_only {
        bail!("a worker option may reach the turn only on a deny-only rule");
    }
    if rule.grant_pointers.is_empty() {
        bail!("a worker option may reach the turn only on a rule that declares its grant pointers");
    }
    for response in responses {
        let ValueTemplate::Literal { value } = &response.reply else {
            bail!("a worker option may reach the turn only where every reply is a literal");
        };
        if rule
            .grant_pointers
            .iter()
            .any(|pointer| !grants_nothing(value.pointer(pointer)))
        {
            bail!(
                "a worker option may reach the turn only where no reply grants anything at the \
                 rule's grant pointers"
            );
        }
    }
    Ok(())
}

const MAX_WORKER_OPTION_LABEL_BYTES: usize = 128;

fn validate_worker_option_label(label: &str) -> Result<()> {
    if label.is_empty()
        || label.len() > MAX_WORKER_OPTION_LABEL_BYTES
        || label.chars().any(char::is_control)
    {
        bail!("worker option label must be non-empty, bounded and free of control characters");
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationRule {
    #[serde(default)]
    when: Vec<ValuePredicate>,
    value: ValueTemplate,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValuePredicate {
    pointer: String,
    equals: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum ValueTemplate {
    Literal {
        value: Value,
    },
    Pointer {
        pointer: String,
        #[serde(default)]
        optional: bool,
        #[serde(default = "default_template_string_limit")]
        max_string_bytes: usize,
    },
    Object {
        fields: BTreeMap<String, ValueTemplate>,
    },
    Array {
        values: Vec<ValueTemplate>,
    },
    Digest {
        pointer: String,
    },
    JsonString {
        pointer: String,
        max_bytes: usize,
    },
    /// The value at `pointer` when its canonical JSON fits `max_bytes`, and
    /// null when it does not. An absent pointer is refused.
    Bounded {
        pointer: String,
        max_bytes: usize,
    },
}

fn default_template_string_limit() -> usize {
    64 * 1024
}

fn validate_structured_session_profile(profile: &StructuredSessionProfile) -> Result<()> {
    fn identifier(label: &str, value: &str) -> Result<()> {
        if value.is_empty()
            || value.len() > 256
            || !value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/')
            })
        {
            bail!("{label} is not a bounded portable identifier");
        }
        Ok(())
    }
    fn file_name(label: &str, value: &str) -> Result<()> {
        let path = std::path::Path::new(value);
        if path.components().count() != 1
            || !matches!(
                path.components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            bail!("{label} must be one relative file name");
        }
        Ok(())
    }
    ryeos_engine::protocol_vocabulary::validate_env_name(&profile.workload_home_env)
        .map_err(|error| anyhow!(error))?;
    let http_transport = profile.transport == ProfileTransport::HttpSse;
    if http_transport != profile.http_sse.is_some() {
        bail!("structured-session HTTP credential block contradicts its transport");
    }
    if let Some(credentials) = &profile.http_sse {
        for name in [&credentials.username_env, &credentials.password_env] {
            ryeos_engine::protocol_vocabulary::validate_env_name(name)
                .map_err(|error| anyhow!(error))?;
        }
        if credentials.listener_stdout_prefix.is_empty()
            || credentials.listener_stdout_prefix.len() > 512
            || credentials
                .listener_stdout_prefix
                .chars()
                .any(char::is_control)
            || !credentials.readiness_path.starts_with('/')
            || !credentials.event_path.starts_with('/')
            || credentials.readiness_schema.is_empty()
            || credentials.event_type_pointer.is_empty()
            || credentials.event_properties_pointer.is_empty()
        {
            bail!("structured-session HTTP boot contract is invalid");
        }
    }
    if http_transport && !profile.initialization.is_empty() {
        bail!("structured-session HTTP transport admits no initialization handshake");
    }
    for route in &profile.routes {
        if route.http_method.is_some() != http_transport
            || route.http_path.is_some() != http_transport
            || route.http_body_schema.is_some() != http_transport
        {
            bail!("structured-session route HTTP addressing contradicts its transport");
        }
    }
    for request in &profile.server_requests {
        if request.reply_http_path.is_some() != http_transport {
            bail!("structured-session reply HTTP path contradicts its transport");
        }
        validate_expiry_action(request)?;
    }
    if let Some(workload_client) = &profile.workload_client
        && workload_client
            .cli_endpoint_env
            .as_deref()
            .is_some_and(|endpoint| {
                endpoint != ryeos_runtime::workload_client::WORKLOAD_CLIENT_ENDPOINT_ENV
            })
    {
        bail!("structured-session workload-client endpoint environment is not current");
    }
    if profile.configuration_authority != ConfigurationAuthority::ImmutableArgv {
        bail!("structured-session configuration authority is not immutable argv");
    }
    validate_workload_executable_member(&profile.workload_executable)?;
    if let Some(contract) = &profile.portable_state {
        contract.validate()?;
        contract.validate_configuration_exclusions(&profile.auxiliary_configs)?;
    }
    if let Some(contract) = &profile.credential_subject {
        contract.validate()?;
    }
    file_name(
        "structured-session baseline destination",
        &profile.baseline_destination,
    )?;
    ryeos_state::objects::validate_session_auxiliary_configs(
        &profile.baseline_destination,
        &profile.auxiliary_configs,
    )?;
    ryeos_state::objects::validate_session_runtime_configs(&profile.runtime_configs)?;
    profile
        .configuration_absence
        .validate_runtime_configs(&profile.runtime_configs)?;
    if let Some(requirement) = &profile.external_candidate {
        // The controller's exclusive-session start owner admits and prepares
        // the exact connector, configuration adapter, capability, and contact
        // permit before this bridge is spawned. The provider-neutral bridge
        // validates the retained requirement shape but must not duplicate or
        // synthesize that protected authority from provider-specific files.
        requirement.validate()?;
    }
    if profile.workload_args.len() > 64
        || profile
            .workload_args
            .iter()
            .any(|arg| arg.len() > 4096 || arg.chars().any(char::is_control))
        || profile.initialization.len() > 8
        || profile.routes.len() > 128
        || profile.notifications.len() + profile.ignored_notifications.len() > 256
        || profile.server_requests.len() > 32
        || profile.route_sets.len() > 16
    {
        bail!("structured-session profile exceeds a mechanical count bound");
    }
    let mut route_ids = HashSet::new();
    let mut methods = HashSet::new();
    for route in &profile.routes {
        identifier("structured-session route id", &route.id)?;
        identifier("structured-session route method", &route.method)?;
        if !route_ids.insert(route.id.as_str()) {
            bail!("structured-session profile contains a duplicate route id");
        }
        if !methods.insert(route.method.as_str()) {
            bail!("structured-session profile maps one upstream method more than once");
        }
        if route.fixed_params.len() > 32
            || route.workspace_fields.len() > 8
            || route.forbidden_non_null_fields.len() > 32
            || route.forbidden_fields.len() > 32
            || route.observations.len() > 16
            || route.post_success_routes.len() > 8
        {
            bail!("structured-session route exceeds a mapping bound");
        }
    }
    for (route_set, routes) in &profile.route_sets {
        identifier("structured-session route set", route_set)?;
        if routes.is_empty()
            || routes.len() > 128
            || routes
                .iter()
                .any(|route| !route_ids.contains(route.as_str()))
        {
            bail!("structured-session route set contains an unknown or invalid route");
        }
    }
    for route in &profile.routes {
        let mut post_routes = HashSet::new();
        for post_route_id in &route.post_success_routes {
            identifier("structured-session post-success route", post_route_id)?;
            if post_route_id == &route.id || !post_routes.insert(post_route_id.as_str()) {
                bail!("structured-session post-success route graph is not acyclic and unique");
            }
            let post_route = profile
                .routes
                .iter()
                .find(|candidate| &candidate.id == post_route_id)
                .ok_or_else(|| anyhow!("structured-session post-success route is absent"))?;
            if post_route.audience != RouteAudience::Runtime
                || post_route
                    .session_binding
                    .as_ref()
                    .map(|binding| binding.action)
                    != Some(SessionBindingAction::Require)
                || !post_route.post_success_routes.is_empty()
                || !post_route.observations.is_empty()
                || post_route.ceremony.is_some()
                || !matches!(post_route.result_retention, ResultRetention::Ephemeral)
            {
                bail!(
                    "structured-session post-success route is not an inert runtime-only binding operation"
                );
            }
        }
        for routes in profile.route_sets.values() {
            if routes.contains(&route.id)
                && route
                    .post_success_routes
                    .iter()
                    .any(|post_route| !routes.contains(post_route))
            {
                bail!("structured-session post-success route escapes its source route set");
            }
        }
    }
    if let Some(recovery) = &profile.recovery {
        identifier(
            "structured-session recovery resume route",
            &recovery.resume_route,
        )?;
        identifier(
            "structured-session recovery inspect route",
            &recovery.inspect_route,
        )?;
        if recovery.resume_route == recovery.inspect_route
            || recovery.route_sets.is_empty()
            || recovery.route_sets.len() > 16
            || recovery
                .route_sets
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            bail!("structured-session recovery contract is not canonical");
        }
        for route_set in &recovery.route_sets {
            let routes = profile
                .route_sets
                .get(route_set)
                .ok_or_else(|| anyhow!("structured-session recovery route set is absent"))?;
            if !routes.contains(&recovery.resume_route) || !routes.contains(&recovery.inspect_route)
            {
                bail!("structured-session recovery routes are outside their admitted route set");
            }
        }
        for (route_id, action) in [
            (&recovery.resume_route, SessionBindingAction::BindExpected),
            (&recovery.inspect_route, SessionBindingAction::Require),
        ] {
            let route = profile
                .routes
                .iter()
                .find(|route| &route.id == route_id)
                .ok_or_else(|| anyhow!("structured-session recovery route is absent"))?;
            if route.audience != RouteAudience::Runtime
                || route.session_binding.as_ref().map(|binding| binding.action) != Some(action)
            {
                bail!("structured-session recovery route has the wrong audience or binding");
            }
        }
    }
    let mut notification_methods = HashSet::new();
    for notification in &profile.notifications {
        identifier(
            "structured-session notification method",
            &notification.method,
        )?;
        identifier("structured-session event type", &notification.event_type)?;
        if !discriminator_reads_the_message(&notification.when) {
            bail!(
                "structured-session notification discriminator must be bounded predicates over the message"
            );
        }
        validate_turn_edges(&notification.observations, true)?;
        notification_methods.insert(notification.method.as_str());
    }
    // Rules and ignored entries for one method together: at most one of them
    // can hold for any message.
    let selectors: Vec<(&str, &[ValuePredicate])> = profile
        .notifications
        .iter()
        .map(|rule| (rule.method.as_str(), rule.when.as_slice()))
        .chain(
            profile
                .ignored_notifications
                .iter()
                .map(|ignored| (ignored.method.as_str(), ignored.when.as_slice())),
        )
        .collect();
    for (index, (method, when)) in selectors.iter().enumerate() {
        for (other_method, other_when) in &selectors[index + 1..] {
            if method == other_method && !predicates_are_disjoint(when, other_when)? {
                bail!(
                    "structured-session notification rules for `{method}` can both hold; every \
                     pair must require different values at one shared pointer"
                );
            }
        }
    }
    for route in &profile.routes {
        validate_turn_edges(&route.observations, route.turn_start)?;
        if !route.progress_notifications.is_empty() && !route.turn_start {
            bail!("structured-session command progress is admitted only on a turn-starting route");
        }
        for method in &route.progress_notifications {
            if profile
                .notifications
                .iter()
                .filter(|rule| &rule.method == method)
                .count()
                != 1
            {
                bail!("structured-session progress notification must map to exactly one rule");
            }
        }
    }
    let mut request_methods = HashSet::new();
    for request in &profile.server_requests {
        identifier("structured-session server-request method", &request.method)?;
        identifier(
            "structured-session operation class",
            &request.operation_class,
        )?;
        for response in [
            &request.responses.accept,
            &request.responses.decline,
            &request.responses.expire,
        ] {
            validate_worker_option_label(&response.worker_option_label)?;
        }
        validate_turn_scope(request)?;
        if let Some(review) = &request.review_content {
            validate_review_content(review, &profile.notifications)?;
        }
        if !request_methods.insert(request.method.as_str()) {
            bail!("structured-session profile contains a duplicate server-request method");
        }
    }
    for ignored in &profile.ignored_notifications {
        identifier(
            "structured-session ignored notification method",
            &ignored.method,
        )?;
        if ignored.schema.is_empty() || !discriminator_reads_the_message(&ignored.when) {
            bail!("structured-session ignored notification is invalid");
        }
    }
    for route in &profile.routes {
        if let Some(current) = &route.current_turn {
            identifier(
                "structured-session current-turn field",
                &current.request_field,
            )?;
            if current.request_field.contains('/')
                || ![
                    ryeos_engine::structured_session_profile::BRIDGE_TURN_ID_POINTER,
                    ryeos_engine::structured_session_profile::BRIDGE_UPSTREAM_TURN_ID_POINTER,
                ]
                .contains(&current.send.as_str())
            {
                bail!("structured-session current-turn field sends no bridge turn id");
            }
        }
        if let Some(input) = &route.ryeos_input {
            validate_ryeos_input(route, input)?;
        }
    }
    Ok(())
}

/// A RyeOS input belongs to a turn-starting route, names a bounded pointer
/// into the request params with a non-empty last token, and its template
/// reads nothing outside `/ryeos/`.
fn validate_ryeos_input(route: &RouteRule, input: &RyeosInputRule) -> Result<()> {
    if !route.turn_start {
        bail!("structured-session RyeOS input belongs only to a turn-starting route");
    }
    if !input.pointer.starts_with('/')
        || input.pointer.len() > 512
        || input.pointer.chars().any(char::is_control)
        || input.pointer.split('/').skip(1).any(str::is_empty)
    {
        bail!("structured-session RyeOS input pointer is not a bounded JSON pointer");
    }
    if !template_reads_only(
        &input.template,
        ryeos_engine::structured_session_profile::RYEOS_INPUT_ROOT,
    ) {
        bail!("structured-session RyeOS input template reads outside `/ryeos/`");
    }
    Ok(())
}

/// Whether every pointer a template reads lies under `prefix`.
fn template_reads_only(template: &ValueTemplate, prefix: &str) -> bool {
    match template {
        ValueTemplate::Literal { .. } => true,
        ValueTemplate::Pointer { pointer, .. }
        | ValueTemplate::Digest { pointer }
        | ValueTemplate::JsonString { pointer, .. }
        | ValueTemplate::Bounded { pointer, .. } => pointer.starts_with(prefix),
        ValueTemplate::Object { fields } => fields
            .values()
            .all(|field| template_reads_only(field, prefix)),
        ValueTemplate::Array { values } => values
            .iter()
            .all(|value| template_reads_only(value, prefix)),
    }
}

/// The context a RyeOS input template evaluates against: the bridge-built
/// `/ryeos` root alone. No worker message and no caller payload is in it, so
/// nothing either sends can reach or replace `/ryeos`.
fn ryeos_input_context(decision: &Value) -> Value {
    json!({"ryeos":{"decision":decision}})
}

/// Write a RyeOS input value into request params at `pointer`: append to the
/// named array when the pointer ends in `/-`, otherwise set an object member
/// the params do not already carry. A caller value at that member is a
/// refusal, typed, whether or not a fact is pending, so a caller can never
/// stand in for RyeOS.
fn place_ryeos_input(params: &mut Value, pointer: &str, value: Option<Value>) -> Result<()> {
    let (parent, last) = pointer
        .rsplit_once('/')
        .ok_or_else(|| anyhow!("structured-session RyeOS input pointer is not a JSON pointer"))?;
    let token = last.replace("~1", "/").replace("~0", "~");
    if token != "-" && params.pointer(pointer).is_some() {
        return Err(anyhow::Error::new(RefusalClass::RyeosInputShadowed)
            .context("the caller supplied the field RyeOS fills with its own fact"));
    }
    let Some(value) = value else {
        return Ok(());
    };
    match params.pointer_mut(parent) {
        Some(Value::Array(items)) if token == "-" => items.push(value),
        Some(Value::Object(members)) if token != "-" => {
            members.insert(token, value);
        }
        _ => {
            bail!("structured-session RyeOS input pointer names no array or object in the request")
        }
    }
    Ok(())
}

/// Every turn edge reads its turn id from the turn the bridge minted, never
/// from the worker's wire: a start edge's `turn_id` and an end edge's
/// `completed_turn_id` are required pointers at the bridge's turn id. A start
/// edge is admitted only where `start_admitted` holds: on any notification,
/// and on a route only when that route starts the turn.
/// A pausing rule can be accepted, declares a bounded pause lifetime, and
/// excludes only the message id or members under its params from its match;
/// a rule that does not pause declares neither field.
fn validate_expiry_action(rule: &ServerRequestRule) -> Result<()> {
    use ryeos_engine::structured_session_profile::{
        MAX_MATCH_EXCLUDE_POINTERS, MAX_PAUSE_LIFETIME_SECONDS,
    };
    if rule.on_expiry != ExpiryAction::Pause {
        if rule.pause_lifetime_seconds.is_some() || !rule.match_exclude_pointers.is_empty() {
            bail!(
                "structured-session pause_lifetime_seconds and match_exclude_pointers need \
                 on_expiry `pause`"
            );
        }
        return Ok(());
    }
    if rule.deny_only {
        bail!("a deny-only structured-session server request cannot pause");
    }
    if !rule
        .pause_lifetime_seconds
        .is_some_and(|seconds| (1..=MAX_PAUSE_LIFETIME_SECONDS).contains(&seconds))
    {
        bail!("structured-session on_expiry `pause` needs a bounded pause_lifetime_seconds");
    }
    if rule.match_exclude_pointers.len() > MAX_MATCH_EXCLUDE_POINTERS {
        bail!("structured-session match exclude pointers exceed their bound");
    }
    let mut seen = HashSet::new();
    for pointer in &rule.match_exclude_pointers {
        let under_params = pointer
            .strip_prefix("/params/")
            .is_some_and(|rest| !rest.is_empty() && !rest.split('/').any(str::is_empty));
        if pointer.len() > 512
            || pointer.chars().any(char::is_control)
            || !(pointer == "/id" || under_params)
            || !seen.insert(pointer.as_str())
        {
            bail!(
                "structured-session match exclude pointer `{pointer}` must be `/id` or name a \
                 member under `/params/`, once"
            );
        }
    }
    Ok(())
}

fn validate_turn_edges(observations: &[ObservationRule], start_admitted: bool) -> Result<()> {
    let bridge_turn_id = |template: Option<&ValueTemplate>| {
        matches!(
            template,
            Some(ValueTemplate::Pointer { pointer, optional: false, .. })
                if pointer == ryeos_engine::structured_session_profile::BRIDGE_TURN_ID_POINTER
        )
    };
    for observation in observations {
        let ValueTemplate::Object { fields } = &observation.value else {
            continue;
        };
        let literal = |name: &str| match fields.get(name) {
            Some(ValueTemplate::Literal { value }) => value.as_str(),
            _ => None,
        };
        if literal("kind") != Some("state") {
            continue;
        }
        match (literal("expected"), literal("next")) {
            (Some("idle"), Some("turn_running")) => {
                if !bridge_turn_id(fields.get("turn_id")) {
                    bail!("a turn start edge must take its turn id from the bridge");
                }
                if !start_admitted {
                    bail!("a route's turn start edge is admitted only on a turn-starting route");
                }
            }
            (Some("turn_running"), Some("idle"))
                if !bridge_turn_id(fields.get("completed_turn_id")) =>
            {
                bail!("a turn end edge must take its completed turn id from the bridge");
            }
            _ => {}
        }
    }
    Ok(())
}

fn load_profile_schemas(
    profile_root: &std::path::Path,
    profile: &StructuredSessionProfile,
) -> Result<HashMap<String, Value>> {
    let mut identities = HashSet::new();
    for step in &profile.initialization {
        if let Some(schema) = &step.response_schema {
            identities.insert(schema.clone());
        }
    }
    for route in &profile.routes {
        identities.insert(route.request_schema.clone());
        identities.insert(route.response_schema.clone());
    }
    for notification in &profile.notifications {
        identities.insert(notification.schema.clone());
    }
    identities.extend(
        profile
            .ignored_notifications
            .iter()
            .map(|ignored| ignored.schema.clone()),
    );
    for request in &profile.server_requests {
        identities.insert(request.schema.clone());
    }
    if let Some(mapping) = profile
        .workload_client
        .as_ref()
        .and_then(|client| client.structured_session.as_ref())
    {
        identities.insert(mapping.request_schema.clone());
        identities.insert(mapping.response_schema.clone());
    }
    if identities.len() > 512 {
        bail!("structured-session profile references too many schemas");
    }
    let mut output = HashMap::new();
    let mut total = 0usize;
    for identity in identities {
        let relative = std::path::Path::new(&identity);
        if relative.is_absolute()
            || relative.as_os_str().is_empty()
            || relative
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            bail!("structured-session schema identity is not a safe local path");
        }
        let path = profile_root.join(relative);
        let bytes = lillux::read_regular_file_bounded_no_follow(&path, 8 * 1024 * 1024)
            .with_context(|| format!("read admitted schema `{identity}` through Lillux"))?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| anyhow!("structured-session schema bytes overflow"))?;
        if total > 16 * 1024 * 1024 {
            bail!("structured-session schemas exceed their aggregate byte ceiling");
        }
        let schema: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("decode admitted schema `{identity}`"))?;
        reject_nonlocal_schema_refs(&schema, 0)?;
        jsonschema::validator_for(&schema)
            .map_err(|error| anyhow!("compile admitted schema `{identity}`: {error}"))?;
        output.insert(identity, schema);
    }
    Ok(output)
}

fn reject_nonlocal_schema_refs(value: &Value, depth: usize) -> Result<()> {
    if depth > 128 {
        bail!("structured-session schema exceeds nesting bound");
    }
    match value {
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str)
                && !reference.starts_with("#/")
            {
                bail!("structured-session schema contains a non-local reference");
            }
            for value in object.values() {
                reject_nonlocal_schema_refs(value, depth + 1)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                reject_nonlocal_schema_refs(value, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Why the bridge refused a workload message or a RyeOS control. It rides on
/// the error as a context so the refusal can be reported by class without
/// reading any message content.
#[derive(Debug, Clone, Copy)]
enum RefusalClass {
    UnknownNotification,
    UnknownServerRequest,
    SchemaViolation,
    UnrecordedApprovalDecision,
    /// The reply a decision would send is not the reply recorded when the
    /// request arrived, or the decision names another option set or label.
    ApprovalReplyDigestMismatch,
    /// A reply template of the request's rule did not evaluate against the
    /// arriving request, so no fixed reply could be recorded.
    ApprovalReplyUnevaluableAtArrival,
    /// A turn-starting route was asked for while the bridge holds a turn.
    TurnAlreadyRunning,
    /// The worker reported a different id of its own within one turn.
    UpstreamTurnIdChanged,
    /// A lifecycle edge names a turn the bridge does not hold.
    TurnEdgeMismatch,
    /// Rules exist for the notification's method, but none selects it.
    UnmappedNotification,
    /// More than one rule selects the notification.
    AmbiguousNotification,
    /// A request names a turn other than the one the bridge holds.
    TurnIdNotCurrent,
    /// An accept does not name the newest reviewable content delivered for
    /// the request's item, or none was delivered.
    ApprovalReviewContentMismatch,
    /// A turn-starting route was asked for while the worker is still running
    /// the turn the bridge ended because its approval paused.
    PausedTurnStillRunning,
    /// A late accept was armed while a turn runs, while a paused turn is still
    /// running, or beside another armed accept.
    PausedAcceptNotArmable,
    /// A caller supplied the request field a route's RyeOS input fills.
    RyeosInputShadowed,
}

impl RefusalClass {
    fn code(self) -> &'static str {
        match self {
            Self::UnknownNotification => "unknown_notification",
            Self::UnknownServerRequest => "unknown_server_request",
            Self::SchemaViolation => "schema_violation",
            Self::UnrecordedApprovalDecision => "unrecorded_approval_decision",
            Self::ApprovalReplyDigestMismatch => "approval_reply_digest_mismatch",
            Self::ApprovalReplyUnevaluableAtArrival => "approval_reply_unevaluable_at_arrival",
            Self::TurnAlreadyRunning => "turn_already_running",
            Self::UpstreamTurnIdChanged => "upstream_turn_id_changed",
            Self::TurnEdgeMismatch => "turn_edge_mismatch",
            Self::UnmappedNotification => "unmapped_notification",
            Self::AmbiguousNotification => "ambiguous_notification",
            Self::TurnIdNotCurrent => "turn_id_not_current",
            Self::ApprovalReviewContentMismatch => "approval_review_content_mismatch",
            Self::PausedTurnStillRunning => "paused_turn_still_running",
            Self::PausedAcceptNotArmable => "paused_accept_not_armable",
            Self::RyeosInputShadowed => "ryeos_input_shadowed",
        }
    }
}

impl std::fmt::Display for RefusalClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for RefusalClass {}

const MAX_REFUSED_METHOD_BYTES: usize = 128;

/// The refused approval decision, only when it is a short plain identifier,
/// so a refusal never echoes arbitrary control content.
fn refused_decision_label(decision: &str) -> &str {
    if !decision.is_empty()
        && decision.len() <= 32
        && decision
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        decision
    } else {
        "<non-identifier>"
    }
}

/// The refused message's method name, only when it is a plain protocol
/// identifier. Anything else is not reported, so a refusal event can never
/// carry message content.
fn refused_method_label(message: &Value) -> Option<String> {
    let method = message.get("method")?.as_str()?;
    (!method.is_empty()
        && method.len() <= MAX_REFUSED_METHOD_BYTES
        && method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-./:".contains(&byte)))
    .then(|| method.to_owned())
}

/// Bounded, non-secret observation of a refused workload message: a class
/// and, when it is a plain identifier, the method name. Never a payload.
fn bridge_refusal_event(class: &str, method: Option<&str>) -> Value {
    json!({
        "event_type":"bridge.refused",
        "payload":{"class":class,"method":method}
    })
}

/// Last best-effort delivery of queued observations before the bridge exits
/// on a fatal refusal, so the daemon retains why the session ended. A missing
/// or late acknowledgement is not an error: the bridge is already failing.
fn flush_fatal_observations(
    channel: &mut lillux::InheritedDuplexChannel,
    events: &Mutex<EventQueue>,
    incoming: &std::sync::mpsc::Receiver<std::result::Result<Frame, String>>,
    next_sequence: &mut u64,
    previous_digest: &mut Option<String>,
    pending: &mut Option<PendingObservationBatch>,
) {
    const FLUSH_WAIT: Duration = Duration::from_secs(5);
    let deadline = MonotonicDeadline::after(FLUSH_WAIT);
    let await_ack = |incoming: &std::sync::mpsc::Receiver<std::result::Result<Frame, String>>,
                     through: u64,
                     digest: &str| {
        while !deadline.has_elapsed() {
            match incoming.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(frame))
                    if matches!(frame.kind, FrameKind::ObservationAck)
                        && frame.request_id.is_none()
                        && frame
                            .body
                            .as_ref()
                            .and_then(|body| body.get("through_sequence"))
                            .and_then(Value::as_u64)
                            == Some(through)
                        && frame
                            .body
                            .as_ref()
                            .and_then(|body| body.get("batch_digest"))
                            .and_then(Value::as_str)
                            == Some(digest) =>
                {
                    return true;
                }
                Ok(Ok(_)) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return false,
            }
        }
        false
    };
    if let Some(in_flight) = pending.take() {
        if !await_ack(incoming, in_flight.through_sequence, &in_flight.digest) {
            return;
        }
        let Some(next) = in_flight.through_sequence.checked_add(1) else {
            return;
        };
        *next_sequence = next;
        *previous_digest = Some(in_flight.digest);
    }
    let Ok(mut queue) = events.lock() else { return };
    let Ok(Some((body, through, digest))) =
        queue.take_batch(128, *next_sequence, previous_digest.as_deref())
    else {
        return;
    };
    drop(queue);
    let sent = write_frame(
        channel,
        &Frame {
            protocol: WIRE_PROTOCOL.to_owned(),
            version: WIRE_VERSION,
            kind: FrameKind::ObservationBatch,
            request_id: None,
            body: Some(body),
        },
    );
    if sent.is_ok() {
        let _ = await_ack(incoming, through, &digest);
    }
}

fn main() {
    // Panic payloads can include provider messages or configuration. The
    // executable reports only a category and never resumes protocol work.
    std::panic::set_hook(Box::new(|_| {
        eprintln!("ryeos-structured-session-bridge: internal panic");
    }));
    let mut lifecycle = BridgeLifecycle::default();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&mut lifecycle)))
        .unwrap_or_else(|_| Err(anyhow!("structured-session bridge panicked")));
    let local_exit = lifecycle.shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE));
    let failed = result.is_err() || !local_exit.settled();
    if let Err(error) = result {
        eprintln!("ryeos-structured-session-bridge: {error:#}");
    }
    if !local_exit.settled() {
        eprintln!("ryeos-structured-session-bridge: local cleanup incomplete: {local_exit:?}");
    }
    // Preserve all outstanding owners until this executable's terminal
    // boundary. In particular, do not unwind an unresolved child's blocking
    // destructor or release broker/source keepalives on an ordinary return.
    // The daemon must still prove its complete enclosing lifetime settled.
    std::process::exit(i32::from(failed));
}

fn run(lifecycle: &mut BridgeLifecycle) -> Result<()> {
    lillux::disable_process_core_dumps().map_err(anyhow::Error::msg)?;
    // Read and close the secret descriptor before anything else is started, so
    // no later child can ever hold it. The descriptor number is consumed from
    // the environment here and is never visible to the workload.
    // SAFETY: the signed launch protocol gives this process unique ownership of
    // the named descriptor; this runs during single-threaded startup.
    let delivered_secrets = unsafe { read_delivered_session_secrets(SESSION_SECRET_FD_ENV)? };
    let workspace = required_env("RYEOS_WORKSPACE")?;
    let workload_home = required_env("RYEOS_WORKLOAD_HOME")?;
    let route_set = required_env("RYEOS_STRUCTURED_SESSION_ROUTE_SET")?;
    let allowed_effect_classes = required_env("RYEOS_STRUCTURED_SESSION_EFFECT_CLASSES")?
        .split(',')
        .map(|effect| match effect {
            "pure_read" => Ok(RouteEffectClass::PureRead),
            "session_mutation" => Ok(RouteEffectClass::SessionMutation),
            "external_effect" => Ok(RouteEffectClass::ExternalEffect),
            "credential_read" => Ok(RouteEffectClass::CredentialRead),
            "credential_write" => Ok(RouteEffectClass::CredentialWrite),
            "credential_delete" => Ok(RouteEffectClass::CredentialDelete),
            _ => bail!("structured-session effect-class ceiling is not canonical"),
        })
        .collect::<Result<HashSet<_>>>()?;
    let boot_identity = required_env("RYEOS_SESSION_BOOT_IDENTITY")?;
    require_absolute_normalized("workspace", &workspace)?;
    require_absolute_normalized("workload home", &workload_home)?;
    if workspace == workload_home || workspace.starts_with(&(workload_home.clone() + "/")) {
        bail!("workspace must not be inside the workload home");
    }
    let profile_path = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .ok_or_else(|| anyhow!("structured-session bridge requires an admitted profile"))?;
    let profile_bytes = read_admitted_profile_bytes(&profile_path)?;
    let profile_value: Value =
        serde_json::from_slice(&profile_bytes).context("decode structured-session profile")?;
    // The version is checked before the typed decode, so an older profile is
    // refused by its schema rather than by a field the current one dropped.
    require_current_profile_schema(&profile_value)?;
    let item_route_params =
        match optional_env(ryeos_engine::route_fixed_params::ROUTE_FIXED_PARAMS_ENV)? {
            None => Default::default(),
            Some(encoded) => {
                let decoded: Value =
                    serde_json::from_str(&encoded).context("decode item route_fixed_params")?;
                let params = ryeos_engine::route_fixed_params::parse_route_fixed_params(&decoded)?;
                ryeos_engine::route_fixed_params::check_route_fixed_params_against_profile(
                    &profile_value,
                    &route_set,
                    &params,
                )?;
                params
            }
        };
    let mut profile: StructuredSessionProfile =
        serde_json::from_value(profile_value).context("decode structured-session profile")?;
    extend_route_fixed_params(&mut profile.routes, &item_route_params)?;
    if profile.schema_version
        != ryeos_engine::structured_session_profile::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION
    {
        bail!("unsupported structured-session profile schema");
    }
    validate_structured_session_profile(&profile)?;
    let profile_digest = ryeos_state::objects::canonical_value_digest(&serde_json::from_slice::<
        Value,
    >(&profile_bytes)?)?;
    let expected = required_env("RYEOS_STRUCTURED_SESSION_PROFILE_HASH")?;
    if expected != profile_digest {
        bail!("structured-session profile differs from its admitted digest");
    }
    if !profile.route_sets.contains_key(&route_set) {
        bail!("structured-session route set is not admitted by the profile");
    }
    let executable_name = std::path::Path::new(&profile.workload_executable);
    let baseline_name = std::path::Path::new(&profile.baseline_config);
    if baseline_name.components().count() != 1
        || !matches!(
            baseline_name.components().next(),
            Some(std::path::Component::Normal(_))
        )
    {
        bail!("structured-session baseline config must be one relative file name");
    }
    let baseline_config = profile_path
        .parent()
        .ok_or_else(|| anyhow!("structured-session profile has no parent"))?
        .join(baseline_name);
    let external_root = required_env("RYEOS_EXTERNAL_ROOT")?;
    let external_realizations = required_env("RYEOS_EXTERNAL_REALIZATIONS")?;
    let external_delivery: ryeos_state::objects::ExternalRealizationDelivery =
        serde_json::from_str(&required_env("RYEOS_EXTERNAL_DELIVERY")?)
            .context("decode external realization delivery")?;
    require_absolute_normalized("external realization root", &external_root)?;
    // The launch owner may hand a file realization over as its own inherited
    // descriptor instead of placing it in the runtime view. Adopt those
    // descriptors first, once, before anything else can name their numbers.
    let retained_files = adopt_retained_realization_files(
        optional_env(ryeos_state::objects::EXTERNAL_REALIZATION_DESCRIPTORS_ENV)?.as_deref(),
        &external_realizations,
    )?;
    let (executable, workload_argv0, mut workload_handles) =
        resolve_pinned_executable_with_delivery(
            std::path::Path::new(&external_root),
            &external_realizations,
            &profile.workload_realization_id,
            executable_name,
            external_delivery,
            &retained_files,
        )?;
    let executable_search = optional_env("RYEOS_EXECUTABLE_SEARCH")?;
    let (executable_path, mut inherited_descriptors) =
        resolve_pinned_executable_search_with_delivery(
            std::path::Path::new(&external_root),
            &external_realizations,
            executable_search.as_deref(),
            external_delivery,
        )?;
    let session_process_environment =
        optional_env(ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV)?;
    let (mut session_process_environment, mut environment_descriptors, secret_environment) =
        resolve_session_process_environment_with_delivery(
            std::path::Path::new(&workspace),
            std::path::Path::new(&external_root),
            &external_realizations,
            session_process_environment.as_deref(),
            external_delivery,
            &retained_files,
            delivered_secrets,
        )?;
    inherited_descriptors.append(&mut environment_descriptors);
    inherited_descriptors.append(&mut workload_handles);
    if std::env::var_os(ryeos_runtime::workload_client::WORKLOAD_CLIENT_CHANNEL_ENV).is_some() {
        let workload_client = profile.workload_client.as_ref().ok_or_else(|| {
            anyhow!("workload-client channel was supplied to a profile that did not admit it")
        })?;
        // SAFETY: the admitted target-channel plan gives this bridge unique
        // ownership of the named connected descriptor. Lillux owns adoption
        // and immediately prevents inheritance into the untrusted workload.
        let channel = unsafe {
            lillux::take_inherited_duplex_channel_from_env(
                ryeos_runtime::workload_client::WORKLOAD_CLIENT_CHANNEL_ENV,
            )
            .map_err(anyhow::Error::msg)?
        };
        let mut supported = Vec::new();
        if workload_client.cli_endpoint_env.is_some() {
            supported.push(ryeos_runtime::workload_client::WorkloadClientIngress::Cli);
        }
        if workload_client.structured_session.is_some() {
            supported
                .push(ryeos_runtime::workload_client::WorkloadClientIngress::StructuredSession);
        }
        lifecycle.broker = Some(workload_client_broker::start(channel, &supported)?);
        let broker = lifecycle.broker.as_ref().expect("installed broker owner");
        if let Some(endpoint) = broker.endpoint() {
            let endpoint_env = workload_client
                .cli_endpoint_env
                .as_ref()
                .ok_or_else(|| anyhow!("CLI ingress lacks admitted endpoint environment"))?;
            if session_process_environment
                .insert(endpoint_env.clone(), endpoint.to_owned())
                .is_some()
            {
                bail!("workload-client endpoint collided with admitted process environment");
            }
        }
    }
    verify_compatibility_baseline_config(
        std::path::Path::new(&workload_home),
        &baseline_config,
        &profile.baseline_destination,
    )?;
    for config in &profile.auxiliary_configs {
        verify_compatibility_baseline_config(
            std::path::Path::new(&workload_home),
            &profile_path
                .parent()
                .ok_or_else(|| anyhow!("structured-session profile has no parent"))?
                .join(&config.source),
            &config.destination,
        )?;
    }
    for config in &profile.runtime_configs {
        let source = profile_path
            .parent()
            .ok_or_else(|| anyhow!("structured-session profile has no parent"))?
            .join(&config.source);
        verify_runtime_configuration(&source, std::path::Path::new(&config.destination))?;
    }
    let schemas = load_profile_schemas(
        profile_path
            .parent()
            .ok_or_else(|| anyhow!("structured-session profile has no parent"))?,
        &profile,
    )?;
    // SAFETY: the signed launch protocol gives this process unique ownership
    // of the connected session descriptor minted by the typed isolation
    // authority. Lillux performs the raw ownership conversion and immediately
    // protects the adopted channel from further inheritance.
    let mut channel = unsafe {
        lillux::take_inherited_duplex_channel_from_env("RYEOS_SESSION_FD")
            .map_err(anyhow::Error::msg)?
    };
    let events = Arc::new(Mutex::new(EventQueue::default()));
    let (workload_result_sender, workload_results) = sync_channel::<WorkloadCommandResult>(32);
    let (pending_control_sender, pending_controls) = sync_channel::<PendingControl>(32);
    for name in &profile.required_process_environment {
        if !session_process_environment.contains_key(name) && !secret_environment.contains_key(name)
        {
            bail!("required process environment `{name}` is absent from admitted session inputs");
        }
    }
    let mut app = StructuredWorkload::start_with_secrets(
        lifecycle,
        executable.to_str().ok_or_else(|| {
            anyhow!("pinned structured-session workload executable path is not UTF-8")
        })?,
        &workspace,
        &workload_home,
        profile,
        route_set,
        allowed_effect_classes,
        schemas,
        Arc::clone(&events),
        pending_controls,
        workload_result_sender.clone(),
        workload_argv0
            .to_str()
            .ok_or_else(|| anyhow!("descriptor-rooted workload argv[0] is not valid UTF-8"))?,
        executable_path.as_deref(),
        &session_process_environment,
        inherited_descriptors,
        secret_environment,
    )?;
    // Retain the broker owner for the complete workload lifetime. Its worker
    // threads retain the listener and protected channel; this guard documents
    // that their endpoint is scoped to this bridge boot.
    app.workload_channel = lifecycle.broker.as_ref().map(|broker| broker.channel());
    if let Err(error) = app.initialize() {
        // Upstream stderr can contain credentials and must stay private.
        // Report only the exact child's OS status, never its output. This is
        // diagnostic context, not daemon-owned cleanup/settlement testimony.
        return Err(match lifecycle.process()?.try_exit() {
            Ok(Some(status)) => error.context(format!(
                "structured workload initialization failed; child status: {status:?}"
            )),
            Ok(None) => error
                .context("structured workload initialization failed; child exit not yet observed"),
            Err(_) => {
                error.context("structured workload initialization failed; child status unavailable")
            }
        });
    }
    protect_profile_home(std::path::Path::new(&workload_home))?;
    let mut workload_termination = Some(
        lifecycle
            .process()?
            .cooperative_termination()
            .map_err(anyhow::Error::msg)
            .context("pin structured-session workload termination authority")?,
    );
    let held_turn = app.held_turn.clone();
    let app = Arc::new(Mutex::new(app));
    write_frame(
        &mut channel,
        &Frame {
            protocol: WIRE_PROTOCOL.to_owned(),
            version: WIRE_VERSION,
            kind: FrameKind::Ready,
            request_id: None,
            body: Some(json!({"boot_identity":boot_identity})),
        },
    )?;
    let reader = channel
        .try_clone()
        .context("clone RyeOS session reader descriptor")?;
    let (session_sender, session_incoming) = sync_channel(128);
    lillux::task::spawn_host_task("ryeos-session-control-reader", move || {
        read_session_frames(reader, session_sender)
    })
    .context("start bounded RyeOS session reader")?
    .detach();
    let mut next_observation_sequence = 1u64;
    let mut previous_observation_digest: Option<String> = None;
    let mut pending_observation: Option<PendingObservationBatch> = None;
    let mut active_request: Option<String> = None;
    let mut active_controls = HashSet::new();
    let mut cancelled_requests = HashSet::new();
    let mut cancelled_workload = false;
    let mut pending_workload_termination: Option<(
        String,
        lillux::PendingCooperativeChildTermination,
    )> = None;
    let mut pending_cancelled_responses: HashSet<String> = HashSet::new();
    let mut pending_cancellation_protocol_error: Option<&'static str> = None;
    let mut serve = || -> Result<()> {
        loop {
            let workload_terminated = pending_workload_termination
                .as_ref()
                .map(|(_, pending)| pending.has_exited().map_err(anyhow::Error::msg))
                .transpose()
                .context("observe cooperatively terminated structured-session workload")?
                .unwrap_or(false);
            if workload_terminated {
                let (request_id, _) = pending_workload_termination
                    .take()
                    .expect("checked pending workload termination");
                write_error(&mut channel, &request_id, "request cancelled")?;
                for pending_id in pending_cancelled_responses.drain() {
                    write_error(&mut channel, &pending_id, "request cancelled")?;
                }
                if let Some(reason) = pending_cancellation_protocol_error.take() {
                    bail!("{reason}");
                }
            }
            if let Some(cancelled_request_id) = pending_workload_termination
                .as_ref()
                .map(|pending| pending.0.clone())
            {
                match session_incoming.recv_timeout(Duration::from_millis(50)) {
                    Ok(Ok(frame)) => {
                        if validate_incoming_frame(&frame).is_ok()
                            && matches!(frame.kind, FrameKind::Request | FrameKind::Control)
                        {
                            let Some(request_id) = frame.request_id.as_deref() else {
                                pending_cancellation_protocol_error.get_or_insert(
                                    "request received during cancellation has no request id",
                                );
                                continue;
                            };
                            if request_id == cancelled_request_id
                                || pending_cancelled_responses.contains(request_id)
                            {
                                pending_cancellation_protocol_error.get_or_insert(
                                "daemon reused a pending cancelled structured-session request id",
                            );
                            } else if pending_cancelled_responses.len()
                                >= MAX_PENDING_SERVER_REQUESTS
                            {
                                pending_cancellation_protocol_error.get_or_insert(
                                    "structured-session cancellation response backlog is exhausted",
                                );
                            } else {
                                pending_cancelled_responses.insert(request_id.to_owned());
                            }
                        } else {
                            pending_cancellation_protocol_error.get_or_insert(
                            "invalid or unexpected structured-session frame during cancellation",
                        );
                        }
                    }
                    Ok(Err(_)) => {
                        pending_cancellation_protocol_error
                            .get_or_insert("RyeOS session reader failed during cancellation");
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        pending_cancellation_protocol_error
                            .get_or_insert("RyeOS session reader disconnected during cancellation");
                        lillux::time::sleep(Duration::from_millis(50));
                    }
                }
                continue;
            }
            while let Ok((request_id, outcome)) = workload_results.try_recv() {
                if cancelled_requests.contains(&request_id) {
                    // Progress is not settlement: retain the cancellation marker
                    // until this command's terminal output has also been drained.
                    if !matches!(&outcome, Ok(WorkloadCommandOutput::Delta(_))) {
                        cancelled_requests.remove(&request_id);
                    }
                    continue;
                }
                let outcome = match outcome {
                    Ok(WorkloadCommandOutput::Delta(body)) => {
                        if active_request.as_deref() != Some(request_id.as_str()) {
                            bail!("structured-session progress names an inactive command");
                        }
                        write_frame(
                            &mut channel,
                            &Frame {
                                protocol: WIRE_PROTOCOL.to_owned(),
                                version: WIRE_VERSION,
                                kind: FrameKind::Delta,
                                request_id: Some(request_id),
                                body: Some(body),
                            },
                        )?;
                        continue;
                    }
                    Ok(WorkloadCommandOutput::Final(body)) => Ok(body),
                    Err(error) => Err(error),
                };
                if active_controls.remove(&request_id) {
                    match outcome {
                        Ok(result) => write_final(&mut channel, &request_id, result)?,
                        Err(error) => write_error(&mut channel, &request_id, &error)?,
                    }
                    continue;
                }
                if active_request.as_deref() != Some(request_id.as_str()) {
                    bail!("structured-session workload settled an unknown request");
                }
                active_request = None;
                match outcome {
                    Ok(result) => write_final(&mut channel, &request_id, result)?,
                    Err(error) => write_error(&mut channel, &request_id, &error)?,
                }
            }
            match app.try_lock() {
                Ok(mut app) => {
                    app.drain_incoming()
                        .and_then(|()| app.expire_server_requests())?;
                }
                Err(std::sync::TryLockError::WouldBlock) => {}
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    bail!("structured-session workload state is poisoned")
                }
            };
            if pending_observation.is_none() {
                let event_batch = events
                    .lock()
                    .map_err(|_| anyhow!("structured-session event queue is poisoned"))?
                    .take_batch(
                        128,
                        next_observation_sequence,
                        previous_observation_digest.as_deref(),
                    )?;
                if let Some((body, through_sequence, digest)) = event_batch {
                    write_frame(
                        &mut channel,
                        &Frame {
                            protocol: WIRE_PROTOCOL.to_owned(),
                            version: WIRE_VERSION,
                            kind: FrameKind::ObservationBatch,
                            request_id: None,
                            body: Some(body),
                        },
                    )?;
                    pending_observation = Some(PendingObservationBatch {
                        through_sequence,
                        digest,
                        deadline: MonotonicDeadline::after(OBSERVATION_ACK_TIMEOUT),
                    });
                }
            }
            if pending_observation
                .as_ref()
                .is_some_and(|pending| pending.deadline.has_elapsed())
            {
                bail!("RyeOS did not durably acknowledge the observation batch");
            }
            if events
                .lock()
                .map_err(|_| anyhow!("event queue is poisoned"))?
                .command_progress
                .as_ref()
                .is_some_and(|progress| !progress.acknowledged && progress.deadline.has_elapsed())
            {
                bail!("RyeOS did not durably acknowledge command progress");
            }
            let frame = match session_incoming.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(frame)) => frame,
                Ok(Err(reason)) => bail!("RyeOS session reader failed: {reason}"),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    bail!("RyeOS session reader disconnected")
                }
            };
            validate_incoming_frame(&frame)?;
            match frame.kind {
                FrameKind::Request | FrameKind::Control => {
                    let request_id = frame
                        .request_id
                        .as_deref()
                        .ok_or_else(|| anyhow!("request frame has no request id"))?;
                    let body = frame.body.ok_or_else(|| anyhow!("request has no body"))?;
                    if cancelled_workload {
                        write_error(
                            &mut channel,
                            request_id,
                            "structured-session workload was cancelled and is no longer reusable",
                        )?;
                        continue;
                    }
                    let control = matches!(frame.kind, FrameKind::Control);
                    if active_request.is_some() {
                        if !control
                            || body.get("kind").and_then(Value::as_str) != Some("approval_decision")
                        {
                            bail!(
                                "only an approval decision may run full-duplex with an active structured-session request"
                            );
                        }
                        if !active_controls.insert(request_id.to_owned()) {
                            bail!("daemon reused an active structured-session control id");
                        }
                        match pending_control_sender.try_send(PendingControl {
                            request_id: request_id.to_owned(),
                            body,
                        }) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                bail!("structured-session approval control backlog is exhausted")
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                bail!(
                                    "structured-session command worker stopped accepting controls"
                                )
                            }
                        }
                        continue;
                    }
                    active_request = Some(request_id.to_owned());
                    let request_id = request_id.to_owned();
                    let workload = Arc::clone(&app);
                    let sender = workload_result_sender.clone();
                    lillux::task::spawn_host_task("ryeos-structured-session-command", move || {
                        let outcome = workload
                            .lock()
                            .map_err(|_| "structured-session workload state is poisoned".to_owned())
                            .and_then(|mut workload| {
                                workload.command_progress = Some(request_id.clone());
                                let result = if control {
                                    workload.handle_control(body)
                                } else {
                                    let route_workspace = workload.route_workspace.clone();
                                    workload.handle(body, &route_workspace)
                                };
                                workload.command_progress = None;
                                result
                                    .map(WorkloadCommandOutput::Final)
                                    .map_err(|error| format!("{error:#}"))
                            });
                        let _ = sender.send((request_id, outcome));
                    })
                    .context("spawn structured-session command worker")?
                    .detach();
                }
                FrameKind::Cancel => {
                    let request_id = frame
                        .request_id
                        .as_deref()
                        .ok_or_else(|| anyhow!("cancel frame has no request id"))?;
                    if active_request.as_deref() != Some(request_id) {
                        bail!("cancel frame does not name the active request");
                    }
                    // Cancelling ends the session's workload, so a held turn ends
                    // now, typed, even while the cancelled command holds the
                    // workload.
                    end_held_turn(&held_turn, &events, TURN_CANCELLED);
                    // The generic upstream protocol has no universal cancellation
                    // method. Terminating the exact pinned workload is the only
                    // provider-neutral prompt cancellation boundary; this worker
                    // epoch is not reused afterward.
                    let pending = workload_termination
                        .take()
                        .ok_or_else(|| {
                            anyhow!("structured-session workload was already cancelled")
                        })?
                        .request()
                        .map_err(anyhow::Error::msg)
                        .context("terminate cancelled structured-session workload")?;
                    active_request = None;
                    cancelled_requests.insert(request_id.to_owned());
                    for control_id in active_controls.drain() {
                        cancelled_requests.insert(control_id.clone());
                        pending_cancelled_responses.insert(control_id);
                    }
                    pending_workload_termination = Some((request_id.to_owned(), pending));
                    cancelled_workload = true;
                }
                FrameKind::ObservationAck => {
                    if let Some(request_id) = frame.request_id.as_deref() {
                        let body =
                            frame
                                .body
                                .as_ref()
                                .and_then(Value::as_object)
                                .ok_or_else(|| {
                                    anyhow!("command progress acknowledgement is not an object")
                                })?;
                        require_exact_keys(body, &["command_progress_digest"])?;
                        events
                            .lock()
                            .map_err(|_| anyhow!("event queue is poisoned"))?
                            .acknowledge_command_progress(
                                request_id,
                                body["command_progress_digest"].as_str(),
                            )?;
                        continue;
                    }
                    let pending = pending_observation
                        .take()
                        .ok_or_else(|| anyhow!("unsolicited observation acknowledgement"))?;
                    let body = frame
                        .body
                        .as_ref()
                        .and_then(Value::as_object)
                        .ok_or_else(|| {
                            anyhow!("observation acknowledgement body is not an object")
                        })?;
                    require_exact_keys(body, &["through_sequence", "batch_digest"])?;
                    if body.get("through_sequence").and_then(Value::as_u64)
                        != Some(pending.through_sequence)
                        || body.get("batch_digest").and_then(Value::as_str)
                            != Some(pending.digest.as_str())
                    {
                        bail!("observation acknowledgement does not match the contacted batch");
                    }
                    next_observation_sequence = pending
                        .through_sequence
                        .checked_add(1)
                        .ok_or_else(|| anyhow!("observation sequence overflow"))?;
                    events
                        .lock()
                        .map_err(|_| anyhow!("event queue is poisoned"))?
                        .acknowledge_observations(pending.through_sequence)?;
                    previous_observation_digest = Some(pending.digest);
                }
                _ => bail!("daemon sent a non-request frame"),
            }
        }
    };
    // A panic inside the session also reaches the one exit below.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut serve))
        .unwrap_or_else(|_| Err(anyhow!("structured-session bridge panicked")));
    // Whatever ended the session, a held turn ends typed with its minted id;
    // after a failure, or when that end was just queued, observations get one
    // last delivery attempt.
    let ended_turn = close_session_turn(&held_turn, &events, &outcome);
    if outcome.is_err() || ended_turn {
        flush_fatal_observations(
            &mut channel,
            &events,
            &session_incoming,
            &mut next_observation_sequence,
            &mut previous_observation_digest,
            &mut pending_observation,
        );
    }
    outcome
}

fn require_current_profile_schema(profile: &Value) -> Result<()> {
    use ryeos_engine::structured_session_profile::{
        STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION, StructuredSessionProfileSchemaRefusal,
    };
    let found = profile.get("schema_version").and_then(Value::as_u64);
    if found != Some(u64::from(STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION)) {
        return Err(anyhow::Error::new(StructuredSessionProfileSchemaRefusal {
            found,
        }));
    }
    Ok(())
}

fn read_admitted_profile_bytes(path: &std::path::Path) -> Result<Vec<u8>> {
    let profile_bytes = lillux::read_regular_file_bounded_no_follow(
        path,
        u64::try_from(ryeos_state::objects::MAX_STRUCTURED_SESSION_PROFILE_BYTES)?,
    )
    .context("read structured-session profile through Lillux")?;
    if profile_bytes.is_empty()
        || profile_bytes.len() > ryeos_state::objects::MAX_STRUCTURED_SESSION_PROFILE_BYTES
    {
        bail!("structured-session profile is empty or exceeds its bound");
    }
    Ok(profile_bytes)
}

/// Verify the seed prepared by the daemon's persistent-session launch owner.
/// Do not repair or replace it here: the enforced backend has already mounted
/// the exact admitted source read-only at this name, so even a same-content
/// rename would fail. All boot modes use the same daemon preparation contract;
/// missing or divergent bytes are a launch error, not a bridge fallback.
/// Immutable argv remains the configuration authority; file mode alone is not
/// a same-UID boundary (the read-only source mount may expose source mode 0644).
fn verify_compatibility_baseline_config(
    workload_home: &std::path::Path,
    source: &std::path::Path,
    destination_name: &str,
) -> Result<()> {
    let byte_limit = ryeos_state::objects::MAX_SESSION_CONFIGURATION_FILE_BYTES;
    let admitted = lillux::read_regular_file_bounded_no_follow(source, byte_limit as u64)
        .context("read admitted structured-session baseline config through Lillux")?;
    if admitted.is_empty() || admitted.len() > byte_limit {
        bail!("admitted structured-session baseline config is empty or exceeds its bound");
    }
    let home = lillux::PinnedDirectory::open(workload_home)?
        .ok_or_else(|| anyhow!("profile workload home is missing"))?;
    let destination_name = std::ffi::OsStr::new(destination_name);
    let incumbent = home
        .open_pinned_regular(destination_name, false)
        .context("open daemon-prepared compatibility seed through Lillux")?
        .ok_or_else(|| anyhow!("daemon-prepared compatibility seed is missing"))?;
    if incumbent.read_bounded(byte_limit as u64)? != admitted {
        bail!("daemon-prepared compatibility seed differs from the admitted baseline");
    }
    Ok(())
}

fn verify_runtime_configuration(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> Result<()> {
    let limit = ryeos_state::objects::MAX_SESSION_CONFIGURATION_FILE_BYTES;
    let admitted = lillux::read_regular_file_bounded_no_follow(source, limit as u64)?;
    let mounted = lillux::open_pinned_regular_file_no_follow(destination)?;
    if admitted.is_empty() || mounted.read_bounded(limit as u64)? != admitted {
        bail!("mounted runtime configuration differs from admitted source");
    }
    // Byte equality alone cannot prove that a provider will subsequently open
    // the same configuration: every ancestor must also be non-replaceable.
    mounted.verified_read_only_namespace_path()?;
    Ok(())
}

/// File realizations the launch owner delivered as their own inherited
/// descriptor, by realization id. Each holds the one file itself: nothing of
/// it exists in the runtime view, so it has no root, mount or sibling.
#[derive(Default)]
struct RetainedRealizationFiles(BTreeMap<String, lillux::InheritedDescriptorAuthority>);

impl RetainedRealizationFiles {
    fn get(&self, realization_id: &str) -> Option<&lillux::InheritedDescriptorAuthority> {
        self.0.get(realization_id)
    }

    #[cfg(test)]
    fn from_authorities(
        files: impl IntoIterator<Item = (String, lillux::InheritedDescriptorAuthority)>,
    ) -> Self {
        Self(files.into_iter().collect())
    }
}

/// Decode the descriptor delivery document and adopt each descriptor it
/// names. A document naming anything but a pinned file of the sealed set is
/// refused, as is a descriptor that is not a regular file.
fn adopt_retained_realization_files(
    encoded: Option<&str>,
    sealed_realizations: &str,
) -> Result<RetainedRealizationFiles> {
    let Some(encoded) = encoded else {
        return Ok(RetainedRealizationFiles::default());
    };
    let realizations = ryeos_state::objects::ExternalContentRealizationSet::from_value(
        &serde_json::from_str(sealed_realizations)
            .context("decode sealed external realizations for descriptor delivery")?,
    )?;
    let document =
        ryeos_state::objects::ExternalRealizationDescriptors::decode(encoded, &realizations)
            .context("decode external realization descriptor delivery")?;
    let mut files = BTreeMap::new();
    for (id, descriptor) in document.realizations {
        // SAFETY: the launch owner inherited exactly this descriptor into
        // this process for this delivery, and nothing here owns its number
        // yet. Lillux takes sole ownership and prevents further inheritance
        // until it is deliberately retained for the workload.
        let authority = unsafe { lillux::take_inherited_descriptor_authority(descriptor) }
            .map_err(anyhow::Error::msg)?;
        if authority.mount_entry_kind()? != lillux::secure_fs::OpenMountEntryKind::Regular {
            bail!("delivered realization descriptor is not a regular file");
        }
        files.insert(id, authority);
    }
    Ok(RetainedRealizationFiles(files))
}

fn external_realization_root(
    external_root: &std::path::Path,
    mount_root: ryeos_state::objects::ExternalContentMountRoot,
    delivery: ryeos_state::objects::ExternalRealizationDelivery,
) -> Result<&std::path::Path> {
    match delivery {
        ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace => {
            Ok(mount_root.root(Some(external_root))?)
        }
        ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot => {
            Ok(external_root)
        }
    }
}

fn realization_uses_read_only_namespace(
    mount_root: ryeos_state::objects::ExternalContentMountRoot,
    delivery: ryeos_state::objects::ExternalRealizationDelivery,
) -> bool {
    delivery == ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace
        && mount_root == ryeos_state::objects::ExternalContentMountRoot::ExecutionRuntime
}

#[cfg(test)]
fn resolve_pinned_executable(
    external_root: &std::path::Path,
    sealed_realizations: &str,
    realization_id: &str,
    executable_name: &std::path::Path,
) -> Result<(
    std::path::PathBuf,
    std::path::PathBuf,
    Vec<lillux::InheritedDescriptorAuthority>,
)> {
    resolve_pinned_executable_with_delivery(
        external_root,
        sealed_realizations,
        realization_id,
        executable_name,
        ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
        &RetainedRealizationFiles::default(),
    )
}

fn resolve_pinned_executable_with_delivery(
    external_root: &std::path::Path,
    sealed_realizations: &str,
    realization_id: &str,
    executable_name: &std::path::Path,
    delivery: ryeos_state::objects::ExternalRealizationDelivery,
    retained: &RetainedRealizationFiles,
) -> Result<(
    std::path::PathBuf,
    std::path::PathBuf,
    Vec<lillux::InheritedDescriptorAuthority>,
)> {
    let executable_member = executable_name
        .to_str()
        .ok_or_else(|| anyhow!("structured-session workload executable is not UTF-8"))?;
    validate_workload_executable_member(executable_member)?;
    if realization_id.is_empty()
        || realization_id.len() > 128
        || !realization_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("structured-session workload realization id is not canonical");
    }
    let realizations = ryeos_state::objects::ExternalContentRealizationSet::from_value(
        &serde_json::from_str(sealed_realizations)
            .context("decode sealed external realizations")?,
    )?;
    let mut matches = realizations
        .iter()
        .filter(|realization| realization.id == realization_id);
    let realization = matches
        .next()
        .ok_or_else(|| anyhow!("workload realization is not present in the admitted set"))?;
    if matches.next().is_some() {
        bail!("workload realization id is ambiguous");
    }
    // A pinned closure (file or tree) is always admissible. The one other
    // shape is a captured bundle binary: a single regular file whose
    // manifest carries exactly one entry. A captured tree is never a
    // workload executable.
    let captured_single_file = realization.mode
        == ryeos_state::objects::ExternalContentMode::Captured
        && realization.kind == ryeos_state::objects::ExternalContentKind::File
        && realization.entry_count == 1;
    if (realization.mode != ryeos_state::objects::ExternalContentMode::Pinned
        && !captured_single_file)
        || !lillux::valid_hash(&realization.manifest_hash)
        || realization.entry_count == 0
        || realization.total_bytes == 0
    {
        bail!("workload realization is not a non-empty pinned closure or a captured single file");
    }
    let mount = std::path::Path::new(&realization.mount);
    if mount.as_os_str().is_empty()
        || mount.is_absolute()
        || mount
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("workload realization mount is not a safe relative path");
    }
    if let Some(file) = retained.get(&realization.id) {
        // The realization is its own descriptor: there is no root, mount or
        // directory to pin. The workload runs that exact file, and its argv[0]
        // is the descriptor spelling it was started from.
        if realization.kind != ryeos_state::objects::ExternalContentKind::File
            || executable_name.components().count() != 1
            || mount.file_name() != Some(executable_name.as_os_str())
        {
            bail!("delivered file realization does not match the workload executable");
        }
        file.require_executable_regular()?;
        let path = file.path().to_path_buf();
        return Ok((path.clone(), path, vec![file.clone()]));
    }
    let external_root = external_realization_root(external_root, realization.mount_root, delivery)?;
    // The executable and its argv[0] resource path must share one pinned root,
    // even if the pathname is renamed while the workload is being prepared.
    let root = lillux::PinnedDirectory::open(external_root)?
        .ok_or_else(|| anyhow!("external realization root is unavailable"))?;
    let pinned = match realization.kind {
        ryeos_state::objects::ExternalContentKind::File => {
            if executable_name.components().count() != 1
                || mount.file_name() != Some(executable_name.as_os_str())
            {
                bail!("file realization mount does not match the workload executable");
            }
            open_pinned_regular_file_under(&root, mount)?
        }
        ryeos_state::objects::ExternalContentKind::Tree => {
            let directory = open_pinned_directory_under(&root, mount)?;
            open_pinned_regular_file_under(&directory, executable_name).context(
                "open pinned structured-session workload executable from its tree realization",
            )?
        }
    };
    pinned.require_executable()?;
    // Execution-runtime names are usable by ordinary descendants only after
    // Lillux proves the entire namespace spelling immutable. A readonly leaf
    // mount alone is insufficient: a writable ancestor could be rebound.
    let runtime_argv0 = realization_uses_read_only_namespace(realization.mount_root, delivery)
        .then(|| pinned.verified_read_only_namespace_path())
        .transpose()?;
    let executable_handle = pinned.into_inherited_descriptor_path()?;
    let executable = executable_handle.path().to_path_buf();
    if let Some(argv0) = runtime_argv0 {
        return Ok((executable, argv0, vec![executable_handle]));
    }
    let root_handle = root.into_inherited_descriptor_path()?;
    let descriptor_root = root_handle.path();
    let argv0 = match realization.kind {
        ryeos_state::objects::ExternalContentKind::File => descriptor_root.join(mount),
        ryeos_state::objects::ExternalContentKind::Tree => {
            descriptor_root.join(mount).join(executable_name)
        }
    };
    Ok((executable, argv0, vec![executable_handle, root_handle]))
}

#[cfg(test)]
fn resolve_pinned_executable_search(
    external_root: &std::path::Path,
    sealed_realizations: &str,
    encoded: Option<&str>,
) -> Result<(Option<String>, Vec<lillux::InheritedDescriptorAuthority>)> {
    resolve_pinned_executable_search_with_delivery(
        external_root,
        sealed_realizations,
        encoded,
        ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
    )
}

fn resolve_pinned_executable_search_with_delivery(
    external_root: &std::path::Path,
    sealed_realizations: &str,
    encoded: Option<&str>,
    delivery: ryeos_state::objects::ExternalRealizationDelivery,
) -> Result<(Option<String>, Vec<lillux::InheritedDescriptorAuthority>)> {
    let Some(encoded) = encoded else {
        return Ok((None, Vec::new()));
    };
    let search: Vec<ryeos_state::objects::ExecutableSearchPathEntry> =
        serde_json::from_str(encoded).context("decode admitted executable search")?;
    if search.is_empty() || search.len() > ryeos_state::objects::MAX_EXECUTABLE_SEARCH_PATH_ENTRIES
    {
        bail!("admitted executable search has an invalid entry count");
    }
    let realizations = ryeos_state::objects::ExternalContentRealizationSet::from_value(
        &serde_json::from_str(sealed_realizations)
            .context("decode sealed external realizations for executable search")?,
    )?;
    let mut paths = Vec::with_capacity(search.len());
    let mut handles = Vec::with_capacity(search.len());
    let mut seen = HashSet::new();
    for entry in search {
        entry.validate()?;
        if !seen.insert((
            entry.realization_id.clone(),
            entry.relative_directory.clone(),
        )) {
            bail!("admitted executable search contains a duplicate entry");
        }
        let realization = realizations
            .iter()
            .find(|realization| realization.id == entry.realization_id)
            .ok_or_else(|| anyhow!("executable search names an absent realization"))?;
        if realization.kind != ryeos_state::objects::ExternalContentKind::Tree
            || realization.mode != ryeos_state::objects::ExternalContentMode::Pinned
        {
            bail!("executable search requires a pinned tree realization");
        }
        let mut relative = std::path::PathBuf::from(&realization.mount);
        if entry.relative_directory != "." {
            relative.push(&entry.relative_directory);
        }
        let directory = open_pinned_directory(
            external_realization_root(external_root, realization.mount_root, delivery)?,
            &relative,
        )?;
        let path = if realization_uses_read_only_namespace(realization.mount_root, delivery) {
            directory.verified_read_only_namespace_path()?
        } else {
            let handle = directory.into_inherited_descriptor_path()?;
            let path = handle.path().to_path_buf();
            handles.push(handle);
            path
        };
        let path = path
            .to_str()
            .ok_or_else(|| anyhow!("admitted executable search path is not UTF-8"))?;
        if path.contains(':') {
            bail!("admitted executable search path contains a separator");
        }
        paths.push(path.to_owned());
    }
    Ok((Some(paths.join(":")), handles))
}

/// Environment slot holding the number of the sealed secret descriptor. It
/// carries a descriptor number only, never a value.
const SESSION_SECRET_FD_ENV: &str = "RYEOS_SESSION_SECRET_FD";
const SESSION_SECRET_PAYLOAD_SCHEMA: u32 = 1;
/// Largest sealed payload accepted: every admitted secret at the value bound
/// with worst-case JSON escaping, plus generous room for names and framing.
const MAX_SESSION_SECRET_PAYLOAD_BYTES: usize = ryeos_state::objects::MAX_SESSION_DELIVERED_SECRETS
    * (ryeos_state::objects::MAX_SESSION_DELIVERED_SECRET_VALUE_BYTES * 6 + 512)
    + 256;

/// Delivered secret values by secret name, in zeroizing buffers.
type DeliveredSessionSecrets = BTreeMap<String, Zeroizing<String>>;
/// Delivered secret values by environment variable name, in zeroizing buffers.
type SessionSecretEnvironment = BTreeMap<String, Zeroizing<String>>;

struct SessionSecretValue(Zeroizing<String>);

impl<'de> Deserialize<'de> for SessionSecretValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ValueVisitor;
        impl serde::de::Visitor<'_> for ValueVisitor {
            type Value = SessionSecretValue;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(SessionSecretValue(Zeroizing::new(value.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(
                self,
                value: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(SessionSecretValue(Zeroizing::new(value)))
            }
        }
        deserializer.deserialize_string(ValueVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSecretPayload {
    schema: u32,
    values: BTreeMap<String, SessionSecretValue>,
}

/// Adopt, read and close the sealed secret descriptor named by the
/// environment slot `slot`. An absent slot means nothing was delivered.
///
/// # Safety
/// The trusted parent must have installed the descriptor exactly once for this
/// process, and this must run during single-threaded startup.
unsafe fn read_delivered_session_secrets(slot: &str) -> Result<Option<DeliveredSessionSecrets>> {
    if std::env::var_os(slot).is_none() {
        return Ok(None);
    }
    // SAFETY: upheld by this function's caller.
    let payload = unsafe {
        lillux::sealed_secret_descriptor::take_sealed_secret_payload_from_env(
            slot,
            MAX_SESSION_SECRET_PAYLOAD_BYTES,
        )
    }
    .map_err(anyhow::Error::msg)
    .context("read session secret descriptor")?;
    decode_session_secret_payload(&payload).map(Some)
}

/// Decode and bound one sealed payload. Errors name secrets, never carry values.
fn decode_session_secret_payload(payload: &[u8]) -> Result<DeliveredSessionSecrets> {
    let decoded: SessionSecretPayload = serde_json::from_slice(payload)
        .map_err(|_| anyhow!("session secret payload is malformed"))?;
    if decoded.schema != SESSION_SECRET_PAYLOAD_SCHEMA {
        bail!("session secret payload has an unsupported schema");
    }
    if decoded.values.len() > ryeos_state::objects::MAX_SESSION_DELIVERED_SECRETS {
        bail!("session secret payload carries more secrets than a session may name");
    }
    let mut values = BTreeMap::new();
    for (name, value) in decoded.values {
        let text = value.0;
        if text.len() > ryeos_state::objects::MAX_SESSION_DELIVERED_SECRET_VALUE_BYTES {
            bail!("delivered secret `{name}` exceeds its byte bound");
        }
        if text.chars().any(char::is_control) {
            bail!("delivered secret `{name}` holds control characters");
        }
        values.insert(name, text);
    }
    Ok(values)
}

#[cfg(test)]
fn resolve_session_process_environment(
    workspace: &std::path::Path,
    external_root: &std::path::Path,
    sealed_realizations: &str,
    encoded: Option<&str>,
) -> Result<(
    BTreeMap<String, String>,
    Vec<lillux::InheritedDescriptorAuthority>,
)> {
    let (environment, handles, _) = resolve_session_process_environment_with_delivery(
        workspace,
        external_root,
        sealed_realizations,
        encoded,
        ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
        &RetainedRealizationFiles::default(),
        None,
    )?;
    Ok((environment, handles))
}

fn resolve_session_process_environment_with_delivery(
    workspace: &std::path::Path,
    external_root: &std::path::Path,
    sealed_realizations: &str,
    encoded: Option<&str>,
    external_delivery: ryeos_state::objects::ExternalRealizationDelivery,
    retained: &RetainedRealizationFiles,
    delivered_secrets: Option<DeliveredSessionSecrets>,
) -> Result<(
    BTreeMap<String, String>,
    Vec<lillux::InheritedDescriptorAuthority>,
    SessionSecretEnvironment,
)> {
    let Some(encoded) = encoded else {
        if delivered_secrets.is_some() {
            bail!("a session secret descriptor was supplied but no process environment names one");
        }
        return Ok((BTreeMap::new(), Vec::new(), BTreeMap::new()));
    };
    if encoded.len() > ryeos_state::objects::MAX_PREPARED_SESSION_PROCESS_ENVIRONMENT_BYTES {
        bail!("prepared session process environment exceeds its encoded byte bound");
    }
    let prepared: ryeos_state::objects::PreparedSessionProcessEnvironment =
        serde_json::from_str(encoded).context("decode admitted session process environment")?;
    prepared.validate()?;
    let bindings = prepared.bindings;
    let delivery = prepared.runtime_view_delivery;
    // The retained bindings name which secrets the session expects; the
    // descriptor must carry exactly those, so a missing, extra or stray
    // delivery fails before any workload exists.
    let named_secrets =
        ryeos_state::objects::session_process_environment_delivered_secret_names(&bindings);
    match (&delivered_secrets, named_secrets.is_empty()) {
        (None, false) => bail!(
            "session process environment names delivered secrets but no session secret descriptor was supplied"
        ),
        (Some(_), true) => bail!(
            "a session secret descriptor was supplied but no process environment names a delivered secret"
        ),
        (Some(delivered), false)
            if !named_secrets
                .iter()
                .map(String::as_str)
                .eq(delivered.keys().map(String::as_str)) =>
        {
            bail!("session secret descriptor names differ from the delivered secret bindings")
        }
        _ => {}
    }
    let realizations = ryeos_state::objects::ExternalContentRealizationSet::from_value(
        &serde_json::from_str(sealed_realizations)
            .context("decode sealed external realizations for session process environment")?,
    )?;
    let runtime_view = if bindings.values().any(|value| {
        matches!(
            value,
            ryeos_state::objects::SessionProcessEnvironmentValue::RuntimeViewDirectory { .. }
        )
    }) {
        let mut view = lillux::PinnedDirectory::open(workspace)?
            .ok_or_else(|| anyhow!("worker runtime workspace is unavailable"))?;
        for component in [".ryeos", "cache", "ryeos-runtime"] {
            let name = std::ffi::OsStr::new(component);
            view = match &delivery {
                ryeos_state::objects::SessionRuntimeViewDelivery::DescriptorWorkspace => {
                    view.open_or_create_child(name, 0o700)?
                }
                ryeos_state::objects::SessionRuntimeViewDelivery::MountedNamespace { .. } => {
                    view.open_child_directory(name)?.ok_or_else(|| {
                        anyhow!("prepared runtime-view component `{component}` is missing")
                    })?
                }
            };
        }
        if matches!(
            &delivery,
            ryeos_state::objects::SessionRuntimeViewDelivery::DescriptorWorkspace
        ) {
            view.tighten_owner_private_directory()?;
        }
        Some(view)
    } else {
        None
    };

    let mut resolved = BTreeMap::new();
    let mut secret_environment = BTreeMap::new();
    let mut handles = Vec::new();
    for (name, binding) in bindings {
        let value = match binding {
            ryeos_state::objects::SessionProcessEnvironmentValue::Literal { value } => value,
            ryeos_state::objects::SessionProcessEnvironmentValue::DeliveredSecret {
                name: secret,
            } => {
                // The value stays in a zeroizing buffer and is kept out of the
                // plain environment map; the workload spawn alone consumes it.
                let value = delivered_secrets
                    .as_ref()
                    .and_then(|delivered| delivered.get(&secret))
                    .ok_or_else(|| {
                        anyhow!("delivered secret `{secret}` is absent from the session secret descriptor")
                    })?;
                secret_environment.insert(name, Zeroizing::new(value.as_str().to_owned()));
                continue;
            }
            ryeos_state::objects::SessionProcessEnvironmentValue::RuntimeViewDirectory {
                relative_path,
            } => {
                let mut directory = runtime_view
                    .as_ref()
                    .expect("runtime view was required")
                    .try_clone()?;
                if relative_path != "." {
                    for component in std::path::Path::new(&relative_path).components() {
                        let std::path::Component::Normal(component) = component else {
                            unreachable!("runtime-view path was validated");
                        };
                        directory = match &delivery {
                            ryeos_state::objects::SessionRuntimeViewDelivery::DescriptorWorkspace => {
                                directory.open_or_create_child(component, 0o700)?
                            }
                            ryeos_state::objects::SessionRuntimeViewDelivery::MountedNamespace { .. } => {
                                directory.open_child_directory(component)?
                                    .ok_or_else(|| anyhow!("prepared runtime-view directory is missing"))?
                            }
                        };
                    }
                }
                let path = match &delivery {
                    ryeos_state::objects::SessionRuntimeViewDelivery::DescriptorWorkspace => {
                        directory.tighten_owner_private_directory()?;
                        let handle = directory.into_inherited_descriptor_path()?;
                        let path = handle.path().to_path_buf();
                        handles.push(handle);
                        path
                    }
                    ryeos_state::objects::SessionRuntimeViewDelivery::MountedNamespace {
                        destinations,
                    } => directory.verified_writable_mount_namespace_path(&destinations[&name])?,
                };

                path.to_str()
                    .ok_or_else(|| anyhow!("runtime-view path is not UTF-8"))?
                    .to_owned()
            }
            ryeos_state::objects::SessionProcessEnvironmentValue::RealizationPath {
                realization_id,
                relative_path,
                path_kind,
            } => {
                let realization = realizations
                    .iter()
                    .find(|realization| realization.id == realization_id)
                    .ok_or_else(|| {
                        anyhow!("session process environment names an absent realization")
                    })?;
                if realization.mode != ryeos_state::objects::ExternalContentMode::Pinned {
                    bail!("session process environment requires a pinned realization");
                }
                let is_file = realization.kind == ryeos_state::objects::ExternalContentKind::File;
                if is_file
                    && (relative_path != "."
                        || path_kind
                            != ryeos_state::objects::SessionProcessEnvironmentPathKind::File)
                {
                    bail!(
                        "session process environment addresses a file realization only as the file itself"
                    );
                }
                if let Some(file) = retained.get(&realization.id) {
                    // The file was delivered as its own descriptor: its path
                    // is that descriptor, with no view or namespace spelling.
                    let value = file
                        .path()
                        .to_str()
                        .ok_or_else(|| anyhow!("delivered realization path is not UTF-8"))?
                        .to_owned();
                    handles.push(file.clone());
                    resolved.insert(name, value);
                    continue;
                }
                let mut relative = std::path::PathBuf::from(&realization.mount);
                if !is_file && relative_path != "." {
                    relative.push(&relative_path);
                }
                let external_root = external_realization_root(
                    external_root,
                    realization.mount_root,
                    external_delivery,
                )?;
                let (path, handle) = match path_kind {
                    ryeos_state::objects::SessionProcessEnvironmentPathKind::Directory => {
                        let directory = open_pinned_directory(external_root, &relative)?;
                        if realization_uses_read_only_namespace(
                            realization.mount_root,
                            external_delivery,
                        ) {
                            (directory.verified_read_only_namespace_path()?, None)
                        } else {
                            let handle = directory.into_inherited_descriptor_path()?;
                            (handle.path().to_path_buf(), Some(handle))
                        }
                    }
                    ryeos_state::objects::SessionProcessEnvironmentPathKind::File => {
                        let file = open_pinned_regular_file(external_root, &relative)?;
                        if realization_uses_read_only_namespace(
                            realization.mount_root,
                            external_delivery,
                        ) {
                            (file.verified_read_only_namespace_path()?, None)
                        } else {
                            let handle = file.into_inherited_descriptor_path()?;
                            (handle.path().to_path_buf(), Some(handle))
                        }
                    }
                };
                let value = path
                    .to_str()
                    .ok_or_else(|| anyhow!("admitted realization path is not UTF-8"))?
                    .to_owned();
                if let Some(handle) = handle {
                    handles.push(handle);
                }
                value
            }
        };
        resolved.insert(name, value);
    }
    Ok((resolved, handles, secret_environment))
}

fn open_pinned_directory(
    root: &std::path::Path,
    relative: &std::path::Path,
) -> Result<lillux::PinnedDirectory> {
    let root = lillux::PinnedDirectory::open(root)?
        .ok_or_else(|| anyhow!("external realization root is unavailable"))?;
    open_pinned_directory_under(&root, relative)
}

fn open_pinned_directory_under(
    root: &lillux::PinnedDirectory,
    relative: &std::path::Path,
) -> Result<lillux::PinnedDirectory> {
    if relative.as_os_str().is_empty()
        || relative.is_absolute()
        || relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("pinned realization directory is not a safe relative path");
    }
    let mut directory = root.try_clone()?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            unreachable!("relative path was validated");
        };
        directory = directory
            .open_child_directory(name)?
            .ok_or_else(|| anyhow!("pinned realization directory is absent"))?;
    }
    Ok(directory)
}

fn open_pinned_regular_file(
    root: &std::path::Path,
    relative: &std::path::Path,
) -> Result<lillux::PinnedRegularFile> {
    let root = lillux::PinnedDirectory::open(root)?
        .ok_or_else(|| anyhow!("external realization root is unavailable"))?;
    open_pinned_regular_file_under(&root, relative)
}

fn open_pinned_regular_file_under(
    root: &lillux::PinnedDirectory,
    relative: &std::path::Path,
) -> Result<lillux::PinnedRegularFile> {
    let name = relative
        .file_name()
        .ok_or_else(|| anyhow!("pinned realization file has no name"))?;
    let parent = relative
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let directory = match parent {
        Some(parent) => open_pinned_directory_under(root, parent)?,
        None => root.try_clone()?,
    };
    directory
        .open_pinned_regular(name, false)?
        .ok_or_else(|| anyhow!("pinned realization file is absent"))
}

fn validate_workload_executable_member(value: &str) -> Result<()> {
    if value.len() > 4096 {
        bail!("structured-session workload executable exceeds its path bound");
    }
    ryeos_state::objects::validate_canonical_project_relative_path(value)
        .context("structured-session workload executable is not a canonical relative member")
}

fn protect_profile_home(root: &std::path::Path) -> Result<()> {
    let home = lillux::PinnedDirectory::open(root)?
        .ok_or_else(|| anyhow!("profile workload home is missing"))?;
    home.tighten_owner_private_directory()
        .context("protect live profile-home root through Lillux")
}

impl StructuredWorkload {
    #[cfg(test)]
    fn start(
        lifecycle: &mut BridgeLifecycle,
        executable: &str,
        workspace: &str,
        workload_home: &str,
        profile: StructuredSessionProfile,
        route_set: String,
        allowed_effect_classes: HashSet<RouteEffectClass>,
        schemas: HashMap<String, Value>,
        events: Arc<Mutex<EventQueue>>,
        pending_controls: Receiver<PendingControl>,
        control_results: SyncSender<WorkloadCommandResult>,
        workload_argv0: &str,
        executable_path: Option<&str>,
        session_process_environment: &BTreeMap<String, String>,
        inherited_descriptors: Vec<lillux::InheritedDescriptorAuthority>,
    ) -> Result<Self> {
        Self::start_with_secrets(
            lifecycle,
            executable,
            workspace,
            workload_home,
            profile,
            route_set,
            allowed_effect_classes,
            schemas,
            events,
            pending_controls,
            control_results,
            workload_argv0,
            executable_path,
            session_process_environment,
            inherited_descriptors,
            BTreeMap::new(),
        )
    }

    fn start_with_secrets(
        lifecycle: &mut BridgeLifecycle,
        executable: &str,
        workspace: &str,
        workload_home: &str,
        profile: StructuredSessionProfile,
        route_set: String,
        allowed_effect_classes: HashSet<RouteEffectClass>,
        schemas: HashMap<String, Value>,
        events: Arc<Mutex<EventQueue>>,
        pending_controls: Receiver<PendingControl>,
        control_results: SyncSender<WorkloadCommandResult>,
        workload_argv0: &str,
        executable_path: Option<&str>,
        session_process_environment: &BTreeMap<String, String>,
        inherited_descriptors: Vec<lillux::InheritedDescriptorAuthority>,
        secret_environment: SessionSecretEnvironment,
    ) -> Result<Self> {
        // The trusted app-server still starts in the controller's pinned B
        // workspace. Its signed route cwd must instead name the guest view
        // when the admitted session executes tools in an external candidate.
        let route_workspace = profile
            .external_candidate
            .as_ref()
            .map(|requirement| requirement.runtime_recipe.cwd.clone())
            .unwrap_or_else(|| workspace.to_owned());
        // Inspect the actual local startup and route filesystem before the
        // workload can bootstrap or select a thread configuration loader.
        configuration_absence::require_absent(
            &profile.configuration_absence,
            workspace,
            &route_workspace,
        )?;
        let mut process_environment = BTreeMap::from([
            ("LANG".to_owned(), "C".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            (profile.workload_home_env.clone(), workload_home.to_owned()),
            ("HOME".to_owned(), workload_home.to_owned()),
        ]);
        if let Some(path) = executable_path {
            process_environment.insert("PATH".to_owned(), path.to_owned());
        }
        process_environment.extend(session_process_environment.clone());
        let http_boot = match (&profile.transport, &profile.http_sse) {
            (ProfileTransport::HttpSse, Some(credentials)) => {
                let username = hex_encode(&lillux::crypto::generate_random_bytes::<16>());
                let password = hex_encode(&lillux::crypto::generate_random_bytes::<32>());
                let mut generated = vec![
                    (credentials.username_env.clone(), username),
                    (credentials.password_env.clone(), password),
                ];
                // The HTTP transport homes the workload's XDG state inside
                // the private home. XDG roots resolve through the OS user
                // record rather than HOME, so redirection must be explicit.
                for (name, value) in [
                    ("XDG_CONFIG_HOME", format!("{workload_home}/.config")),
                    ("XDG_DATA_HOME", format!("{workload_home}/.local/share")),
                    ("XDG_STATE_HOME", format!("{workload_home}/.local/state")),
                    ("XDG_CACHE_HOME", format!("{workload_home}/.cache")),
                ] {
                    if session_process_environment.contains_key(name) {
                        bail!("admitted session inputs collide with the workload XDG home");
                    }
                    process_environment.insert(name.to_owned(), value);
                }
                if let Some(seed_env) = &credentials.seed_path_env {
                    generated.push((
                        seed_env.clone(),
                        format!("{workload_home}/{}", profile.baseline_destination),
                    ));
                }
                for (name, value) in &generated {
                    if session_process_environment.contains_key(name) {
                        bail!("HTTP credential environment collides with admitted session inputs");
                    }
                    process_environment.insert(name.clone(), value.clone());
                }
                let authorization =
                    base64_standard(format!("{}:{}", generated[0].1, generated[1].1));
                Some(format!("Basic {authorization}"))
            }
            (ProfileTransport::StdioJsonRpc, None) => None,
            _ => bail!("structured-session transport contradicts its credential block"),
        };
        if lifecycle.process.is_some() || lifecycle.diagnostics.is_some() {
            bail!("structured workload lifecycle already owns a child or reader");
        }
        for (name, value) in &secret_environment {
            if process_environment.contains_key(name) {
                bail!("delivered secret `{name}` collides with the workload environment");
            }
            process_environment.insert(name.clone(), value.as_str().to_owned());
        }
        // The zeroizing copies end here; the workload's own environment is the
        // only place the values continue to live.
        drop(secret_environment);
        lifecycle.executable_authorities = inherited_descriptors.clone();
        lifecycle.process = Some(
            lillux::SubordinateProcess::spawn(lillux::SubordinateProcessRequest {
                cmd: executable.to_owned(),
                argv0: Some(workload_argv0.to_owned()),
                args: profile.workload_args.clone(),
                cwd: workspace.to_owned(),
                envs: process_environment.into_iter().collect(),
                limits: None,
                inherited_fds: inherited_descriptors,
            })
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("start pinned structured-session workload `{executable}`"))?,
        );
        let process = lifecycle.process.as_mut().expect("installed child owner");
        let output = process
            .take_output()
            .map_err(anyhow::Error::msg)
            .context("capture structured workload stdout")?;
        let stderr = process
            .take_error()
            .map_err(anyhow::Error::msg)
            .context("capture structured workload stderr")?;
        // Drain before any readiness exchange: the provider may emit more
        // than pipe capacity before announcing its HTTP listener or replying
        // to the first stdio request. Starting this after readiness deadlocks
        // that valid startup. Keep ownership across all later startup errors.
        lifecycle.diagnostics = Some(
            stderr
                .start_discarding()
                .context("start structured-session private stderr drain")?,
        );
        let (sender, incoming) = sync_channel(1024);
        let mut workload_reader = None;
        let io = match http_boot {
            None => {
                let input = process
                    .take_input()
                    .map_err(anyhow::Error::msg)
                    .context("capture structured workload stdin")?;
                workload_reader = Some(
                    lillux::task::spawn_host_task("ryeos-structured-session-workload-reader", {
                        let sender = sender.clone();
                        move || match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            read_app_server(output, sender)
                        })) {
                            Ok(exit) => exit,
                            Err(_) => WorkloadReaderExit::Panicked,
                        }
                    })
                    .context("start bounded structured workload reader")?,
                );
                WorkloadIo::Stdio(input)
            }
            Some(authorization) => {
                let http_contract = profile
                    .http_sse
                    .as_ref()
                    .expect("HTTP transport has its admitted contract");
                let base_url = wait_for_loopback_listening(
                    output,
                    &http_contract.listener_stdout_prefix,
                    MonotonicDeadline::after(Duration::from_secs(30)),
                )?;
                let client = ryeos_http_egress::loopback_blocking_client_builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(ROUTE_CALL_TIMEOUT)
                    .build()
                    .context("build structured workload HTTP client")?;
                let server_request_client = ryeos_http_egress::loopback_blocking_client_builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(SERVER_REQUEST_REPLY_TIMEOUT)
                    .build()
                    .context("build structured workload server-request client")?;
                let readiness_url = format!("{}{}", base_url, http_contract.readiness_path);
                let readiness = perform_http_request(
                    &client,
                    &readiness_url,
                    "GET",
                    &authorization,
                    &json!({}),
                )?;
                validate_schema_from_map(&schemas, &http_contract.readiness_schema, &readiness)?;
                // The event stream is a long-lived read; it must never inherit
                // the request client's call deadline.
                let sse_client = ryeos_http_egress::loopback_blocking_client_builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .context("build structured workload event client")?;
                let asks: Vec<(String, String)> = profile
                    .server_requests
                    .iter()
                    .map(|rule| {
                        (
                            rule.method.clone(),
                            rule.correlation.operation_pointer.clone(),
                        )
                    })
                    .collect();
                let sse_base = base_url.clone();
                let sse_authorization = authorization.clone();
                let sse_sender = sender.clone();
                let sse_path = http_contract.event_path.clone();
                let event_type_pointer = http_contract.event_type_pointer.clone();
                let event_properties_pointer = http_contract.event_properties_pointer.clone();
                lillux::task::spawn_host_task("ryeos-structured-session-event-reader", move || {
                    read_http_events(
                        sse_client,
                        sse_base,
                        sse_authorization,
                        sse_path,
                        event_type_pointer,
                        event_properties_pointer,
                        asks,
                        sse_sender,
                    )
                })
                .context("start structured workload event reader")?
                .detach();
                let (request_sender, request_receiver) =
                    sync_channel::<HttpRequest>(HTTP_REQUEST_QUEUE_CAPACITY);
                let request_receiver = Arc::new(Mutex::new(request_receiver));
                for worker_index in 0..HTTP_REQUEST_WORKERS {
                    let requests = Arc::clone(&request_receiver);
                    let responses = sender.clone();
                    lillux::task::spawn_host_task(
                        &format!("ryeos-structured-session-http-{worker_index}"),
                        move || http_request_worker(requests, responses),
                    )
                    .context("start bounded structured workload HTTP executor")?
                    .detach();
                }
                WorkloadIo::Http(HttpWorkload {
                    base_url,
                    client,
                    server_request_client,
                    authorization,
                    ignored_notification_projection: http_contract.ignored_notification_projection,
                    requests: request_sender,
                })
            }
        };
        Ok(Self {
            io,
            incoming,
            workload_reader,
            responses: HashMap::new(),
            server_requests: HashMap::new(),
            workload_channel: None,
            workload_invocations: Vec::new(),
            expired_server_requests: VecDeque::new(),
            seen_server_request_ids: HashSet::new(),
            review_digests: BTreeMap::new(),
            events,
            pending_controls,
            control_results,
            command_progress: None,
            active_progress_notifications: Vec::new(),
            early_command_observations: Vec::new(),
            next_id: 1,
            fatal: None,
            route_workspace,
            workload_home: workload_home.to_owned(),
            ceremony_active: false,
            bound_session_id: None,
            held_turn: HeldTurn::default(),
            paused_turn: None,
            paused_accept: None,
            profile,
            route_set,
            allowed_effect_classes,
            schemas,
            outstanding: HashSet::new(),
            response_bytes: 0,
        })
    }

    fn initialize(&mut self) -> Result<()> {
        for step in self.profile.initialization.clone() {
            if !self.allowed_effect_classes.contains(&step.effect_class) {
                bail!(
                    "structured-session initialization effect `{}` exceeds the root launch ceiling",
                    step.effect_class.as_str()
                );
            }
            if let Some(notification) = step.notification {
                self.send(
                    &json!({"method":notification,"params":step.params}),
                    MonotonicDeadline::after(Duration::from_secs(30)),
                )
                .context("send admitted initialization notification")?;
                continue;
            }
            let result = self
                .call_raw(&step.method, step.params, Duration::from_secs(30))
                .context("exchange admitted initialization request")?;
            if result.get("error").is_some() {
                bail!("structured-session workload rejected initialization");
            }
            if let Some(schema) = step.response_schema.as_deref() {
                self.validate_schema(schema, result.get("result").unwrap_or(&Value::Null))?;
            }
            if let Some(pinned) = step.expected_server_version.as_deref() {
                check_server_version(pinned, result.get("result").unwrap_or(&Value::Null))?;
            }
        }
        Ok(())
    }

    fn handle(&mut self, body: Value, workspace: &str) -> Result<Value> {
        protect_profile_home(std::path::Path::new(&self.workload_home))?;
        self.drain_incoming()?;
        self.expire_server_requests()?;
        if let Some(reason) = self.fatal.as_deref() {
            bail!("structured-session workload protocol is quarantined: {reason}");
        }
        let object = body
            .as_object()
            .ok_or_else(|| anyhow!("structured workload request body must be an object"))?;
        if object.contains_key("ryeos_control") {
            bail!("reserved RyeOS control is not a public session command");
        }
        require_exact_keys(object, &["route_id", "payload"])?;
        let route_id = object
            .get("route_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("structured-session command has no route id"))?;
        let payload = object.get("payload").cloned().unwrap_or_else(|| json!({}));
        let result = self.handle_route(route_id, payload, workspace, RouteAudience::Public);
        protect_profile_home(std::path::Path::new(&self.workload_home))?;
        result
    }

    fn handle_control(&mut self, body: Value) -> Result<Value> {
        protect_profile_home(std::path::Path::new(&self.workload_home))?;
        let control = body
            .as_object()
            .ok_or_else(|| anyhow!("RyeOS session control must be an object"))?;
        let result = match control.get("kind").and_then(Value::as_str) {
            Some("approval_decision") => {
                require_exact_keys(
                    control,
                    &[
                        "kind",
                        "request_id",
                        "request_digest",
                        "decision",
                        "reservation_token",
                        "option_set_digest",
                        "reply_digest",
                        "worker_option_label",
                        "worker_option_scope",
                        "review_digest",
                    ],
                )?;
                let token = control
                    .get("reservation_token")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("approval control has no reservation token"))?;
                if token.is_empty() || token.len() > 256 || token.chars().any(char::is_control) {
                    bail!("approval reservation token is not canonical");
                }
                self.handle_approval_control(control)
            }
            Some("runtime_route") => {
                require_exact_keys(control, &["kind", "route_id", "payload"])?;
                let route_id = control
                    .get("route_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("runtime route control has no route id"))?;
                let payload = control.get("payload").cloned().unwrap_or_else(|| json!({}));
                let workspace = self.route_workspace.clone();
                self.handle_route(route_id, payload, &workspace, RouteAudience::Runtime)
            }
            Some("paused_accept") => self.arm_paused_accept(control),
            Some("runtime_recover") => {
                require_exact_keys(control, &["kind", "upstream_session_id"])?;
                let upstream_session_id = control
                    .get("upstream_session_id")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty() && value.len() <= 256)
                    .ok_or_else(|| anyhow!("runtime recovery has no bounded upstream session id"))?
                    .to_owned();
                self.handle_runtime_recovery(&upstream_session_id)
            }
            _ => bail!("unsupported RyeOS session control"),
        };
        protect_profile_home(std::path::Path::new(&self.workload_home))?;
        result
    }

    fn validate_schema(&self, identity: &str, value: &Value) -> Result<()> {
        validate_schema_from_map(&self.schemas, identity, value)
    }

    fn handle_approval_control(&mut self, control: &Map<String, Value>) -> Result<Value> {
        let request_digest = control
            .get("request_digest")
            .and_then(Value::as_str)
            .filter(|digest| lillux::valid_hash(digest))
            .ok_or_else(|| anyhow!("approval control has no canonical request digest"))?;
        let request = Map::from_iter([
            (
                "operation".to_string(),
                Value::String("approval".to_string()),
            ),
            (
                "requestId".to_string(),
                control
                    .get("request_id")
                    .cloned()
                    .ok_or_else(|| anyhow!("approval control has no request id"))?,
            ),
            (
                "decision".to_string(),
                control
                    .get("decision")
                    .cloned()
                    .ok_or_else(|| anyhow!("approval control has no decision"))?,
            ),
        ]);
        let digest = |key: &str| {
            control
                .get(key)
                .and_then(Value::as_str)
                .filter(|digest| lillux::valid_hash(digest))
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("approval control has no canonical {key}"))
        };
        let worker_option_label = control
            .get("worker_option_label")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("approval control has no worker option label"))?;
        validate_worker_option_label(worker_option_label)?;
        let worker_option_scope = control
            .get("worker_option_scope")
            .and_then(Value::as_str)
            .and_then(WorkerOptionScope::parse)
            .ok_or_else(|| anyhow!("approval control has no admitted worker option scope"))?;
        let review_digest = match control.get("review_digest") {
            None | Some(Value::Null) => None,
            Some(_) => Some(digest("review_digest")?),
        };
        let claim = ApprovalReplyClaim {
            option_set_digest: digest("option_set_digest")?,
            reply_digest: digest("reply_digest")?,
            worker_option_label: worker_option_label.to_owned(),
            worker_option_scope,
            review_digest,
        };
        self.handle_approval(&request, request_digest, &claim)
    }

    /// Rebind the upstream session after a reconnect. The turn the bridge
    /// holds, if any, is kept with its minted id: recovery never mints.
    fn handle_runtime_recovery(&mut self, upstream_session_id: &str) -> Result<Value> {
        let recovery = self
            .profile
            .recovery
            .clone()
            .ok_or_else(|| anyhow!("structured-session profile does not admit recovery"))?;
        if !recovery
            .route_sets
            .iter()
            .any(|route_set| route_set == &self.route_set)
        {
            bail!("active structured-session route set does not admit recovery");
        }
        let resume = self
            .profile
            .routes
            .iter()
            .find(|route| route.id == recovery.resume_route)
            .cloned()
            .ok_or_else(|| anyhow!("admitted recovery resume route disappeared"))?;
        let request_field = resume
            .session_binding
            .as_ref()
            .filter(|binding| binding.action == SessionBindingAction::BindExpected)
            .and_then(|binding| binding.request_field.as_deref())
            .ok_or_else(|| anyhow!("recovery resume route has no expected-session field"))?
            .to_owned();
        let mut resume_payload = Map::new();
        resume_payload.insert(request_field, Value::String(upstream_session_id.to_owned()));
        let workspace = self.route_workspace.clone();
        let resume_result = self.handle_route(
            &recovery.resume_route,
            Value::Object(resume_payload),
            &workspace,
            RouteAudience::Runtime,
        )?;
        require_successful_internal_route(&resume_result, "resume")?;
        let inspect_result = self.handle_route(
            &recovery.inspect_route,
            json!({}),
            &workspace,
            RouteAudience::Runtime,
        )?;
        require_successful_internal_route(&inspect_result, "inspect")?;
        let mut observations = Vec::new();
        for result in [&resume_result, &inspect_result] {
            let values = result
                .get("session_observations")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("internal recovery route omitted its observations"))?;
            observations.extend(values.iter().cloned());
        }
        Ok(json!({
            "response":{"recovered":true},
            "session_observations":observations,
            "result_retention":"ephemeral"
        }))
    }

    fn handle_route(
        &mut self,
        route_id: &str,
        mut params: Value,
        workspace: &str,
        audience: RouteAudience,
    ) -> Result<Value> {
        let admitted = self
            .profile
            .route_sets
            .get(&self.route_set)
            .ok_or_else(|| anyhow!("active structured-session route set disappeared"))?;
        if !admitted.iter().any(|id| id == route_id) {
            bail!("structured-session route is not admitted for this execution");
        }
        let route = self
            .profile
            .routes
            .iter()
            .find(|route| route.id == route_id)
            .cloned()
            .ok_or_else(|| anyhow!("admitted structured-session route is undefined"))?;
        if route.audience != audience {
            bail!("structured-session route is not available on this command surface");
        }
        if !self.allowed_effect_classes.contains(&route.effect_class) {
            bail!(
                "structured-session route effect `{}` exceeds the root launch ceiling",
                route.effect_class.as_str()
            );
        }
        let method = route.method.as_str();
        if matches!(route.ceremony, Some(CeremonyAction::Start)) && self.ceremony_active {
            bail!("one credential enrollment is already active for this worker");
        }
        if route.turn_start && self.held_turn.lock().is_some() {
            return Err(anyhow::Error::new(RefusalClass::TurnAlreadyRunning)
                .context("a turn is already running in this structured session"));
        }
        if route.turn_start && self.paused_turn.is_some() {
            return Err(anyhow::Error::new(RefusalClass::PausedTurnStillRunning)
                .context("the worker is still running the turn whose approval paused"));
        }
        let expected_binding = prepare_session_binding(
            route.session_binding.as_ref(),
            &self.bound_session_id,
            &mut params,
            self.profile.transport == ProfileTransport::StdioJsonRpc,
        )?;
        apply_route_parameters(&route, &mut params, workspace)?;
        if let Some(current) = &route.current_turn {
            bind_current_turn(current, &self.bridge_root(), &mut params)?;
        }
        if let Some(mapping) = self
            .profile
            .workload_client
            .as_ref()
            .and_then(|client| client.structured_session.as_ref())
            .filter(|mapping| mapping.registration_route == route_id)
            && let Some(channel) = self.workload_channel.as_ref().filter(|channel| {
                channel.admits(
                    ryeos_runtime::workload_client::WorkloadClientIngress::StructuredSession,
                )
            })
        {
            // Caller collision was rejected by the route's forbidden-fields
            // contract above. Only this admission-derived presentation may
            // populate the signed registration mapping.
            let template: ValueTemplate = serde_json::from_value(mapping.registration.clone())?;
            let registration = evaluate_template(
                &template,
                &json!({"workload":{"executions":channel.execution_presentation()}}),
            )?;
            params
                .as_object_mut()
                .ok_or_else(|| anyhow!("registration route params are not an object"))?
                .insert(mapping.registration_field.clone(), registration);
        }
        if let Some(input) = &route.ryeos_input {
            let fact = self.pending_decision_fact()?;
            let value = fact
                .map(|fact| evaluate_template(&input.template, &ryeos_input_context(&fact)))
                .transpose()?;
            place_ryeos_input(&mut params, &input.pointer, value)?;
        }
        self.validate_schema(&route.request_schema, &params)?;
        let observed_params = params.clone();
        if !self.active_progress_notifications.is_empty() {
            bail!("nested route cannot replace active progress authority");
        }
        self.active_progress_notifications = route.progress_notifications.clone();
        self.early_command_observations.clear();
        // The turn starts when its admitted request is sent: its id is minted
        // now, so every message the worker sends for it reads the same id.
        let minted_turn = route.turn_start.then(|| {
            let turn = RunningTurn::mint();
            let turn_id = turn.turn_id.clone();
            self.held_turn.hold(turn);
            turn_id
        });
        if let Some(turn_id) = minted_turn.as_deref() {
            self.bind_paused_accept(turn_id)?;
        }
        let response = self.call_raw(method, params, ROUTE_CALL_TIMEOUT);
        self.active_progress_notifications.clear();
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                self.release_unobserved_turn(minted_turn.as_deref());
                return Err(error);
            }
        };
        if response.get("error").is_none() {
            self.validate_schema(
                &route.response_schema,
                response.get("result").unwrap_or(&Value::Null),
            )?;
        }
        // A turn-starting route reads its own turn, which may already have
        // ended by the time its response arrives.
        let bridge = match minted_turn.as_deref() {
            Some(turn_id) => self
                .held_turn
                .current()
                .filter(|turn| turn.turn_id == turn_id)
                .map_or_else(
                    || json!({"turn":"ended","turn_id":turn_id}),
                    |turn| turn.bridge_root(),
                ),
            None => self.bridge_root(),
        };
        let context = json!({"params":observed_params,"response":response.clone(),"bridge":bridge});
        if response.get("error").is_none()
            && !route
                .response_predicates
                .iter()
                .all(|predicate| context.pointer(&predicate.pointer) == Some(&predicate.equals))
        {
            bail!("structured workload response violates an admitted conformance predicate");
        }
        let observations = if response.get("error").is_none() {
            evaluate_observations(&route.observations, &context)?
        } else {
            Vec::new()
        };
        if !route.progress_notifications.is_empty()
            && self.early_command_observations.is_empty()
            && !observations.is_empty()
        {
            // A vendor may answer before emitting its progress notification.
            // Correlate the schema-validated response through the same delta
            // acceptance path before any subsequent callback can dispatch.
            self.emit_command_progress(&observations)?;
        }
        if !self
            .early_command_observations
            .iter()
            .all(|early| observations.contains(early))
        {
            bail!("final command response contradicts its earlier lifecycle observations");
        }
        self.early_command_observations.clear();
        if response.get("error").is_none() {
            self.apply_turn_edges(&observations, minted_turn.as_deref())?;
        } else {
            self.release_unobserved_turn(minted_turn.as_deref());
        }
        if response.get("error").is_none() {
            settle_session_binding(
                route.session_binding.as_ref(),
                expected_binding.as_deref(),
                &response,
                &mut self.bound_session_id,
            )?;
            match route.ceremony {
                Some(CeremonyAction::Start) => self.ceremony_active = true,
                Some(CeremonyAction::Clear) => self.ceremony_active = false,
                _ => {}
            }
            for post_route in &route.post_success_routes {
                let post_result =
                    self.handle_route(post_route, json!({}), workspace, RouteAudience::Runtime)?;
                require_successful_internal_route(&post_result, "post-success")?;
            }
        }
        // structured workload responses are returned to the attached caller but are not
        // a second durable copy of account data, prompts, thread history, or
        // other provider payloads. Durable state is reduced to the typed
        // observations and event journal below.
        let result_retention = match route.result_retention {
            ResultRetention::Ephemeral => "ephemeral",
            ResultRetention::Durable => "durable",
        };
        Ok(
            json!({"response":response,"session_observations":observations,
            "result_retention":result_retention}),
        )
    }

    fn handle_approval(
        &mut self,
        request: &Map<String, Value>,
        expected_request_digest: &str,
        claim: &ApprovalReplyClaim,
    ) -> Result<Value> {
        require_exact_keys(request, &["operation", "requestId", "decision"])?;
        let request_id = request
            .get("requestId")
            .ok_or_else(|| anyhow!("approval has no requestId"))?;
        let key = canonical_id(request_id)?;
        // The vocabulary is RyeOS's recorded decisions, not the upstream
        // protocol's. It is checked before the pending request is looked up,
        // so a refused decision never consumes the request.
        let decision = request
            .get("decision")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("approval decision must be a string"))?;
        if !matches!(decision, "accept" | "decline") {
            return Err(
                anyhow::Error::new(RefusalClass::UnrecordedApprovalDecision).context(format!(
                    "approval decision `{}` is not a RyeOS-recorded decision",
                    refused_decision_label(decision)
                )),
            );
        }
        let acknowledged_through = self
            .events
            .lock()
            .map_err(|_| anyhow!("structured-session event queue is poisoned"))?
            .acknowledged_through;
        prune_expired_server_requests(&mut self.expired_server_requests, acknowledged_through)?;
        let (pending, bridge, replies) = match self.server_requests.get(&key) {
            Some(pending) if pending.request_digest == expected_request_digest => (
                pending.message.clone(),
                pending.bridge.clone(),
                pending.replies.clone(),
            ),
            Some(_) => bail!("approval request digest does not match the pending request"),
            None if self.expired_server_requests.iter().any(|expired| {
                expired.id == key && expired.request_digest == expected_request_digest
            }) =>
            {
                return Ok(json!({
                    "resolved":false,
                    "outcome":"expired",
                    "request_id":request_id,
                    "request_digest":expected_request_digest,
                }));
            }
            // Typed so RyeOS can tell this from a delivery failure: nothing
            // was delivered. It explains the absence only from its own
            // acknowledged expiry of this exact request.
            None => {
                return Ok(json!({
                    "resolved":false,
                    "outcome":"absent",
                    "request_id":request_id,
                    "request_digest":expected_request_digest,
                }));
            }
        };
        let method = pending
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("pending server request has no method"))?;
        let rule = self
            .profile
            .server_requests
            .iter()
            .find(|rule| rule.method == method)
            .cloned()
            .ok_or_else(|| anyhow!("pending server request has no admitted rule"))?;
        let context = template_context(pending, bridge);
        let (chosen, response) = match decision {
            "accept" => (&replies.accept, &rule.responses.accept),
            "decline" => (&replies.decline, &rule.responses.decline),
            _ => unreachable!("decision vocabulary checked above"),
        };
        // The reply sent is the one fixed when the request arrived. The
        // decision must name that option set and that reply, and the template
        // must still yield it; otherwise nothing is sent and the request stays
        // pending.
        let reevaluated = evaluate_template(&response.reply, &context)
            .and_then(|reply| ryeos_state::objects::canonical_value_digest(&reply));
        let bound = claim.option_set_digest == replies.option_set_digest
            && claim.reply_digest == chosen.reply_digest
            && claim.worker_option_label == chosen.worker_option_label
            && claim.worker_option_scope == chosen.worker_option_scope
            && reevaluated.as_deref().ok() == Some(chosen.reply_digest.as_str());
        if !bound {
            return Err(
                anyhow::Error::new(RefusalClass::ApprovalReplyDigestMismatch).context(
                    "approval decision does not name the reply recorded when the request arrived",
                ),
            );
        }
        // An accept of a request whose content is delivered separately must
        // name the newest content delivered for its item.
        if decision == "accept"
            && let Some(review) = &rule.review_content
        {
            let current = review_item(review, &context)
                .and_then(|item| self.current_review_digest(review, &item));
            if current.is_none() || claim.review_digest != current {
                return Err(
                    anyhow::Error::new(RefusalClass::ApprovalReviewContentMismatch).context(
                        "approval accept does not name the newest reviewable content delivered \
                         for the request's item",
                    ),
                );
            }
        }
        let reply = chosen.reply.clone();
        self.server_requests
            .remove(&key)
            .ok_or_else(|| anyhow!("pending server request disappeared"))?;
        if decision == "accept" && !approval_accept_allowed(&rule, &context) {
            bail!("approval with a filesystem, network, or policy delta cannot be accepted");
        }
        self.deliver_server_request_response(request_id, &rule, &reply)?;
        Ok(json!({"resolved":true}))
    }

    fn expire_server_requests(&mut self) -> Result<()> {
        let expired = self
            .server_requests
            .iter()
            .filter(|(_, pending)| pending.expires_at.has_elapsed())
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in expired {
            let PendingServerRequest {
                message: pending,
                bridge,
                replies,
                ..
            } = self
                .server_requests
                .remove(&id)
                .ok_or_else(|| anyhow!("expired approval disappeared"))?;
            let method = pending
                .get("method")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("expired approval has no method"))?;
            let request_id = pending
                .get("id")
                .cloned()
                .ok_or_else(|| anyhow!("expired approval has no id"))?;
            let rule = self
                .profile
                .server_requests
                .iter()
                .find(|rule| rule.method == method)
                .cloned()
                .ok_or_else(|| anyhow!("expired server request has no admitted rule"))?;
            let context = template_context(pending.clone(), bridge);
            let pausing = rule.on_expiry == ExpiryAction::Pause;
            let expiry_event = if pausing {
                let review_digest = rule.review_content.as_ref().and_then(|review| {
                    review_item(review, &context)
                        .and_then(|item| self.current_review_digest(review, &item))
                });
                approval_paused_event(&rule, &context, &replies, review_digest)?
            } else {
                approval_expired_event(&rule, &context, &replies.expire)?
            };
            // The worker gets the `expire` reply either way: it never waits on
            // RyeOS, and nothing is granted by absence.
            self.deliver_server_request_response(&request_id, &rule, &replies.expire.reply)?;
            let event_sequence = self.push_sequenced_event(expiry_event)?;
            if pausing {
                self.end_turn_for_pause(&context);
            }
            self.expired_server_requests
                .push_back(ExpiredServerRequest {
                    id,
                    request_digest: ryeos_state::objects::canonical_value_digest(&pending)?,
                    event_sequence,
                });
            let acknowledged_through = self
                .events
                .lock()
                .map_err(|_| anyhow!("structured-session event queue is poisoned"))?
                .acknowledged_through;
            prune_expired_server_requests(&mut self.expired_server_requests, acknowledged_through)?;
        }
        Ok(())
    }

    fn call_raw(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("structured workload request id overflow"))?;
        let deadline = MonotonicDeadline::after(timeout);
        self.send(&json!({"id":id,"method":method,"params":params}), deadline)?;
        let key = id.to_string();
        if !self.outstanding.insert(key.clone()) {
            bail!("structured-session request id was reused");
        }
        loop {
            self.service_pending_controls()?;
            self.expire_server_requests()?;
            if let Some(response) = self.responses.remove(&key) {
                self.response_bytes = self
                    .response_bytes
                    .saturating_sub(serde_json::to_vec(&response)?.len());
                return Ok(response);
            }
            if let Some(reason) = self.fatal.as_deref() {
                bail!("structured-session workload protocol is quarantined: {reason}");
            }
            let remaining = deadline.remaining();
            if remaining.is_zero() {
                self.outstanding.remove(&key);
                bail!("structured-session workload request `{method}` timed out");
            }
            self.receive_one(remaining.min(Duration::from_millis(50)))?;
        }
    }

    fn service_pending_controls(&mut self) -> Result<()> {
        loop {
            let control = match self.pending_controls.try_recv() {
                Ok(control) => control,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Ok(()),
            };
            let outcome = self
                .handle_control(control.body)
                .map(WorkloadCommandOutput::Final)
                .map_err(|error| error.to_string());
            self.control_results
                .send((control.request_id, outcome))
                .map_err(|_| anyhow!("structured-session control result receiver disconnected"))?;
        }
    }

    fn send(&mut self, message: &Value, deadline: MonotonicDeadline) -> Result<()> {
        if matches!(self.io, WorkloadIo::Http(_)) {
            return self.send_http(message);
        }
        let WorkloadIo::Stdio(input) = &mut self.io else {
            bail!("structured-session transport is not current");
        };
        let mut frame =
            serde_json::to_vec(message).context("encode structured workload message")?;
        frame.push(b'\n');
        input
            .write_all_until(&frame, deadline)
            .context("write structured workload message within its deadline")
    }

    /// Dispatch one admitted message over the HTTP transport. Requests run
    /// on their own thread and settle through the shared incoming channel,
    /// so `call_raw`'s id correlation and deadline stay transport-neutral.
    fn send_http(&mut self, message: &Value) -> Result<()> {
        let (id, method, params) = match (
            message.get("id").filter(|value| !value.is_null()),
            message.get("method").and_then(Value::as_str),
            message.get("params"),
        ) {
            (Some(id), Some(method), params) => (
                id.clone(),
                method,
                params.cloned().unwrap_or_else(|| json!({})),
            ),
            _ => bail!("structured-session HTTP transport exchanges requests only"),
        };
        let route = self
            .profile
            .routes
            .iter()
            .find(|route| route.method == method)
            .cloned()
            .ok_or_else(|| anyhow!("structured-session HTTP route `{method}` is not admitted"))?;
        let (http_method, http_path, http_body_schema) = match (
            &route.http_method,
            &route.http_path,
            &route.http_body_schema,
        ) {
            (Some(http_method), Some(http_path), Some(http_body_schema)) => (
                http_method.clone(),
                http_path.clone(),
                http_body_schema.clone(),
            ),
            _ => bail!("structured-session HTTP route lacks its addressing"),
        };
        let mut substitutions: Vec<(String, String)> = Vec::new();
        let object = params
            .as_object()
            .ok_or_else(|| anyhow!("structured-session HTTP request input is not an object"))?;
        let mut body = params.clone();
        let body_object = body
            .as_object_mut()
            .expect("input object was established above");
        for (placeholder, projection) in &route.http_path_parameters {
            let value = match projection.source {
                HttpPathParameterSource::BoundSession => self
                    .bound_session_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("structured-session HTTP route is not session bound"))?
                    .to_owned(),
                HttpPathParameterSource::Input => {
                    let field = projection.field.as_deref().ok_or_else(|| {
                        anyhow!("structured-session HTTP input path projection lacks its field")
                    })?;
                    let value = object.get(field).and_then(Value::as_str).ok_or_else(|| {
                        anyhow!("structured-session HTTP path field `{field}` is not bounded text")
                    })?;
                    body_object.remove(field);
                    value.to_owned()
                }
            };
            substitutions.push((placeholder.clone(), value));
        }
        let path = substitute_http_path(&http_path, &substitutions)?;
        self.validate_schema(&http_body_schema, &body)?;
        let WorkloadIo::Http(http) = &mut self.io else {
            bail!("structured-session HTTP send requires the HTTP transport");
        };
        let url = format!("{}{}", http.base_url, path);
        http.requests
            .try_send(HttpRequest {
                client: http.client.clone(),
                url,
                method: http_method,
                authorization: http.authorization.clone(),
                body,
                id: Some(id),
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => {
                    anyhow!("structured-session HTTP request executor is saturated")
                }
                TrySendError::Disconnected(_) => {
                    anyhow!("structured-session HTTP request executor stopped")
                }
            })
    }

    /// Deliver one approval or expiry decision. Stdio workloads receive a
    /// JSON-RPC response; HTTP workloads POST the admitted decision body to
    /// the rule's reply path, correlated by the pending request id.
    fn deliver_server_request_response(
        &mut self,
        request_id: &Value,
        rule: &ServerRequestRule,
        response: &Value,
    ) -> Result<()> {
        if matches!(self.io, WorkloadIo::Stdio(_)) {
            return self.send(
                &json!({"id":request_id,"result":response}),
                MonotonicDeadline::after(SERVER_REQUEST_REPLY_TIMEOUT),
            );
        }
        let WorkloadIo::Http(http) = &mut self.io else {
            bail!("structured-session transport is not current");
        };
        let reply_path = rule.reply_http_path.as_deref().ok_or_else(|| {
            anyhow!("structured-session HTTP server request lacks its reply path")
        })?;
        let correlation = canonical_id(request_id)?;
        let mut substitutions = vec![("request_id".to_owned(), correlation.clone())];
        if reply_path.contains("{session_id}") {
            let session = self
                .bound_session_id
                .as_deref()
                .ok_or_else(|| anyhow!("structured-session reply path is not session bound"))?;
            substitutions.push(("session_id".to_owned(), session.to_owned()));
        }
        let path = substitute_http_path(reply_path, &substitutions)?;
        let url = format!("{}{}", http.base_url, path);
        http.requests
            .try_send(HttpRequest {
                client: http.server_request_client.clone(),
                url,
                method: "POST".to_owned(),
                authorization: http.authorization.clone(),
                body: response.clone(),
                id: None,
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => {
                    anyhow!("structured-session HTTP reply executor is saturated")
                }
                TrySendError::Disconnected(_) => {
                    anyhow!("structured-session HTTP reply executor stopped")
                }
            })
    }

    fn receive_one(&mut self, timeout: Duration) -> Result<()> {
        self.settle_workload_invocations()?;
        match self.incoming.recv_timeout(timeout) {
            Ok(Ok(message)) => self.route(message),
            Ok(Err(reason)) => {
                self.fatal = Some(reason.clone());
                self.fail_running_turn(WORKLOAD_FAILED);
                bail!("structured workload reader failed: {reason}")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                self.fail_running_turn(WORKLOAD_FAILED);
                bail!("{}", self.workload_reader_disconnected()?)
            }
        }
    }

    fn drain_incoming(&mut self) -> Result<()> {
        loop {
            self.settle_workload_invocations()?;
            match self.incoming.try_recv() {
                Ok(Ok(message)) => self.route(message)?,
                Ok(Err(reason)) => {
                    self.fatal = Some(reason.clone());
                    self.fail_running_turn(WORKLOAD_FAILED);
                    bail!("structured workload reader failed: {reason}")
                }
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    self.fail_running_turn(WORKLOAD_FAILED);
                    bail!("{}", self.workload_reader_disconnected()?)
                }
            }
        }
    }

    fn workload_reader_disconnected(&mut self) -> Result<String> {
        let exit = self
            .workload_reader
            .take()
            .map(|reader| reader.join())
            .transpose()
            .map_err(|_| anyhow!("structured workload reader task panicked"))?;
        Ok(format!("structured workload reader disconnected: {exit:?}"))
    }

    fn route(&mut self, message: Value) -> Result<()> {
        let method = refused_method_label(&message);
        let routed = self.route_message(message);
        if let Err(error) = &routed {
            let class = error
                .downcast_ref::<RefusalClass>()
                .map_or("message_refused", |class| class.code());
            // Refusing is already the failure being reported; a full event
            // queue must not replace it.
            let _ = self.push_event(bridge_refusal_event(class, method.as_deref()));
            // A refusal while a turn runs ends that turn, typed by the class.
            self.fail_running_turn(class);
        }
        routed
    }

    fn route_message(&mut self, message: Value) -> Result<()> {
        let object = message
            .as_object()
            .ok_or_else(|| anyhow!("structured workload emitted a non-object message"))?;
        let id = object.get("id").filter(|value| !value.is_null());
        let method = object.get("method").and_then(Value::as_str);
        match (id, method) {
            (Some(id), Some(method)) => {
                if let Some(mapping) = self
                    .profile
                    .workload_client
                    .as_ref()
                    .and_then(|client| client.structured_session.as_ref())
                    .filter(|mapping| mapping.method == method)
                    .cloned()
                {
                    return self.handle_workload_invocation(id.clone(), message, mapping);
                }
                let rule = self
                    .profile
                    .server_requests
                    .iter()
                    .find(|rule| rule.method == method)
                    .cloned()
                    .ok_or_else(|| {
                        anyhow::Error::new(RefusalClass::UnknownServerRequest).context(format!(
                            "unknown structured-session server request `{method}`"
                        ))
                    })?;
                self.validate_schema(&rule.schema, message.get("params").unwrap_or(&Value::Null))?;
                if self.server_requests.len() >= MAX_PENDING_SERVER_REQUESTS {
                    bail!("pending structured workload approval bound is exhausted");
                }
                let key = canonical_id(id)?;
                if self.seen_server_request_ids.len() >= MAX_EVENTS {
                    bail!("structured workload server-request lifetime bound is exhausted");
                }
                if !self.seen_server_request_ids.insert(key.clone()) {
                    bail!("structured workload reused a server-request id");
                }
                let request_digest = ryeos_state::objects::canonical_value_digest(&message)?;
                let bridge = self.bridge_root();
                let context = template_context(message.clone(), bridge.clone());
                // Every reply is fixed now, from the request alone; a decision
                // later only chooses one of them.
                let replies =
                    FixedApprovalReplies::at_arrival(&rule, &context).map_err(|error| {
                        anyhow::Error::new(RefusalClass::ApprovalReplyUnevaluableAtArrival).context(
                            format!("approval reply did not evaluate at arrival: {error}"),
                        )
                    })?;
                if self.paused_bridge_root().is_some() {
                    // The request belongs to the turn RyeOS already ended
                    // because an approval in it paused: nothing in that turn
                    // can be decided any more, so it gets the fail-closed
                    // `expire` reply at once and is recorded nowhere.
                    self.deliver_server_request_response(id, &rule, &replies.expire.reply)?;
                    return Ok(());
                }
                if self.deliver_paused_accept(&rule, &context, &replies)? {
                    return Ok(());
                }
                let reply_summary = replies.summary();
                let option_set_digest = replies.option_set_digest.clone();
                if self
                    .server_requests
                    .insert(
                        key,
                        PendingServerRequest {
                            message: message.clone(),
                            bridge,
                            request_digest: request_digest.clone(),
                            replies,
                            expires_at: MonotonicDeadline::after(APPROVAL_TTL),
                        },
                    )
                    .is_some()
                {
                    bail!("structured workload reused a pending server-request id");
                }
                let display = evaluate_template(&rule.display, &context)?;
                let accept_allowed = approval_accept_allowed(&rule, &context);
                let upstream_session_id = context
                    .pointer(&rule.correlation.upstream_session_pointer)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty() && value.len() <= 256)
                    .ok_or_else(|| {
                        anyhow!("server request has no bounded upstream session correlation")
                    })?;
                if self.bound_session_id.as_deref() != Some(upstream_session_id) {
                    bail!("server request does not target the bound upstream session");
                }
                let operation_id = context
                    .pointer(&rule.correlation.operation_pointer)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty() && value.len() <= 256)
                    .ok_or_else(|| {
                        anyhow!("server request has no bounded operation correlation")
                    })?;
                let mut payload = json!({
                    "request_id":id,
                    // The upstream method the rule matched. The daemon
                    // derives the class and the deny-only fact from the
                    // frozen profile's rule for this method.
                    "method":rule.method,
                    "operation_class":rule.operation_class,
                    "upstream_session_id":upstream_session_id,
                    "operation_id":operation_id,
                    "accept_allowed":accept_allowed,
                    "request_digest":request_digest,
                    "replies":reply_summary,
                    "option_set_digest":option_set_digest,
                    "display":display
                });
                if let Some(review) = &rule.review_content {
                    // The item the request names, and the digest of the newest
                    // content delivered for it so far. The daemon reads the
                    // content itself from the delivered events at decision
                    // time; this digest only lets a surface offer accept.
                    let item = review_item(review, &context);
                    let review_digest = item
                        .as_ref()
                        .and_then(|item| self.current_review_digest(review, item));
                    payload["review_required"] = json!(true);
                    payload["review_item"] = json!(item);
                    payload["review_digest"] = json!(review_digest);
                }
                self.push_event(json!({
                    "event_type":"approval.requested",
                    "payload":payload,
                }))
            }
            (Some(id), None) => {
                let key = canonical_id(id)?;
                if !self.outstanding.remove(&key) {
                    bail!("structured-session workload emitted an unsolicited response id");
                }
                let bytes = serde_json::to_vec(&message)?.len();
                self.response_bytes = self
                    .response_bytes
                    .checked_add(bytes)
                    .ok_or_else(|| anyhow!("response byte accounting overflow"))?;
                if self.response_bytes > 8 * 1024 * 1024 {
                    bail!("structured-session response backlog byte ceiling is exhausted");
                }
                if self.responses.insert(key, message).is_some() {
                    bail!("structured workload emitted a duplicate response id");
                }
                Ok(())
            }
            (None, Some(method)) => {
                let context = template_context(message.clone(), self.bridge_root());
                let rule = match select_notification(
                    &self.profile.notifications,
                    &self.profile.ignored_notifications,
                    method,
                    &context,
                )? {
                    SelectedNotification::Rule(rule) => rule.clone(),
                    SelectedNotification::Ignored(ignored) => {
                        let schema = ignored.schema.clone();
                        let value = match &self.io {
                            WorkloadIo::Stdio(_) => message.get("params").unwrap_or(&Value::Null),
                            WorkloadIo::Http(http) => match http.ignored_notification_projection {
                                HttpEventProjection::Envelope => {
                                    message.get("envelope").unwrap_or(&Value::Null)
                                }
                                HttpEventProjection::Properties => {
                                    message.get("params").unwrap_or(&Value::Null)
                                }
                            },
                        };
                        self.validate_schema(&schema, value)?;
                        return Ok(());
                    }
                };
                self.validate_schema(&rule.schema, message.get("params").unwrap_or(&Value::Null))?;
                if !rule.durable {
                    return Ok(());
                }
                if let Some(pointer) = &rule.upstream_session_pointer {
                    let session_id = context
                        .pointer(pointer)
                        .and_then(Value::as_str)
                        .filter(|value| !value.is_empty() && value.len() <= 256)
                        .ok_or_else(|| anyhow!("notification lacks bounded session correlation"))?;
                    if self.bound_session_id.as_deref() != Some(session_id) {
                        bail!("notification does not target the bound upstream session");
                    }
                }
                let payload = evaluate_template(&rule.payload, &context)?;
                if self.paused_turn.is_some() {
                    let observations = evaluate_observations(&rule.observations, &context)?;
                    if self.absorb_paused_turn_event(&payload, &observations) {
                        return Ok(());
                    }
                }
                self.check_upstream_turn_id(&payload)?;
                self.note_review_content(&rule.event_type, &payload)?;
                let mut observations = evaluate_observations(&rule.observations, &context)?;
                if self
                    .active_progress_notifications
                    .iter()
                    .any(|allowed| allowed == method)
                {
                    self.apply_turn_edges(&observations, None)?;
                    self.emit_command_progress(&observations)?;
                    // The notification's lifecycle authority is request-correlated,
                    // not duplicated in the independent pushed-observation stream.
                    return self.push_event(notification_event(&rule, payload, Vec::new()));
                }
                if self.profile.routes.iter().any(|route| {
                    route
                        .progress_notifications
                        .iter()
                        .any(|allowed| allowed == method)
                }) {
                    // A late progress notification cannot acquire command
                    // authority by becoming an uncorrelated lifecycle batch.
                    observations.clear();
                }
                self.apply_turn_edges(&observations, None)?;
                if rule.ceremony_clear {
                    self.ceremony_active = false;
                }
                self.push_event(notification_event(&rule, payload, observations))?;
                self.settle_paused_accept()?;
                let unstarted = rule.ends_unstarted_turn
                    && self
                        .held_turn
                        .lock()
                        .as_ref()
                        .is_some_and(|turn| !turn.start_observed);
                if unstarted {
                    self.fail_running_turn(TURN_ENDED_BEFORE_START);
                }
                Ok(())
            }
            (None, None) => bail!("structured workload message has neither id nor method"),
        }
    }

    fn handle_workload_invocation(
        &mut self,
        rpc_id: Value,
        message: Value,
        mapping: ryeos_engine::structured_session_profile::StructuredSessionInvocationMapping,
    ) -> Result<()> {
        use ryeos_runtime::workload_client::{
            WORKLOAD_CLIENT_PROTOCOL, WorkloadClientIngress, WorkloadClientOperation,
            WorkloadClientRequestFrame, WorkloadInvocationSource,
        };
        let _channel = self
            .workload_channel
            .as_ref()
            .filter(|channel| channel.admits(WorkloadClientIngress::StructuredSession))
            .ok_or_else(|| anyhow!("structured workload invocation ingress was not admitted"))?
            .clone();
        self.validate_schema(
            &mapping.request_schema,
            message.get("params").unwrap_or(&Value::Null),
        )?;
        let context = template_context(message, self.bridge_root());
        // A signed null identity explicitly means absent-or-null, never any
        // caller-selected namespace. Non-null assertions remain exact.
        if !invocation_identity_matches(&mapping.required_values, &context) {
            bail!("structured workload invocation violates its exact signed identity");
        }
        let correlation = |pointer: &str| -> Result<String> {
            context
                .pointer(pointer)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("structured workload invocation lacks correlation"))
        };
        let source = WorkloadInvocationSource::StructuredSession {
            upstream_session_id: correlation(&mapping.session_pointer)?,
            operation_id: correlation(&mapping.operation_pointer)?,
            call_id: correlation(&mapping.call_pointer)?,
        };
        let request_id = source.request_id()?;
        if self.bound_session_id.as_deref()
            != context
                .pointer(&mapping.session_pointer)
                .and_then(Value::as_str)
        {
            bail!("workload invocation does not target the bound upstream session");
        }
        let key = canonical_id(&rpc_id)?;
        if self.seen_server_request_ids.len() >= MAX_EVENTS
            || !self.seen_server_request_ids.insert(key)
        {
            bail!("workload invocation exhausted or reused a server-request identity");
        }
        let request_template: ValueTemplate = serde_json::from_value(mapping.request)?;
        let request = serde_json::from_value(evaluate_template(&request_template, &context)?)?;
        let frame = WorkloadClientRequestFrame {
            protocol: WORKLOAD_CLIENT_PROTOCOL.to_owned(),
            request_id,
            operation: WorkloadClientOperation::Execute(request),
        };
        frame.validate()?;
        let response_template = serde_json::from_value(mapping.response)?;
        if self.workload_invocations.len()
            >= usize::from(ryeos_runtime::workload_client::MAX_WORKLOAD_CLIENT_IN_FLIGHT)
        {
            return self.send_workload_invocation_result(
                &rpc_id,
                &mapping.response_schema,
                &response_template,
                ryeos_runtime::workload_client::WorkloadClientOutcome::Failed {
                    code: "ingress-full".to_owned(),
                    message: "workload ingress result bound exhausted before dispatch".to_owned(),
                    retryable: false,
                },
            );
        }
        // Submit returns immediately. Child execution may freeze this bridge;
        // the daemon owns child settlement and thaw independently of this
        // response consumer. Never wait for a child under the App Server lock.
        self.workload_invocations.push(PendingWorkloadInvocation {
            rpc_id,
            response_schema: mapping.response_schema,
            response_template,
            delivery: WorkloadInvocationDelivery::AwaitingProgress {
                source,
                request: frame,
            },
        });
        Ok(())
    }

    fn settle_workload_invocations(&mut self) -> Result<()> {
        let mut index = 0;
        while index < self.workload_invocations.len() {
            if let WorkloadInvocationDelivery::AwaitingProgress { source, request } =
                &self.workload_invocations[index].delivery
            {
                let acknowledged = self
                    .events
                    .lock()
                    .map_err(|_| anyhow!("event queue is poisoned"))?
                    .command_progress
                    .as_ref()
                    .is_none_or(|progress| progress.acknowledged);
                if !acknowledged
                    || (!self.active_progress_notifications.is_empty()
                        && self.early_command_observations.is_empty())
                {
                    index += 1;
                    continue;
                }
                let channel = self
                    .workload_channel
                    .as_ref()
                    .ok_or_else(|| anyhow!("pending invocation lost its admitted channel"))?;
                match channel.submit(source.clone(), request.clone()) {
                    Ok(receiver) => {
                        self.workload_invocations[index].delivery =
                            WorkloadInvocationDelivery::Submitted(receiver)
                    }
                    Err(_) => {
                        let pending = self.workload_invocations.swap_remove(index);
                        self.send_workload_invocation_result(
                            &pending.rpc_id,
                            &pending.response_schema,
                            &pending.response_template,
                            ryeos_runtime::workload_client::WorkloadClientOutcome::Failed {
                                code: "ingress-refused".to_owned(),
                                message: "workload ingress refused this request before dispatch"
                                    .to_owned(),
                                retryable: false,
                            },
                        )?;
                        continue;
                    }
                }
            }
            let WorkloadInvocationDelivery::Submitted(receiver) =
                &self.workload_invocations[index].delivery
            else {
                unreachable!()
            };
            let frame = match receiver.try_recv() {
                Ok(frame) => frame,
                Err(TryRecvError::Empty) => {
                    index += 1;
                    continue;
                }
                Err(TryRecvError::Disconnected) => {
                    bail!("workload invocation lost its outcome channel")
                }
            };
            frame.validate()?;
            let pending = self.workload_invocations.swap_remove(index);
            self.send_workload_invocation_result(
                &pending.rpc_id,
                &pending.response_schema,
                &pending.response_template,
                frame.outcome,
            )?;
        }
        Ok(())
    }

    fn emit_command_progress(&mut self, observations: &[Value]) -> Result<()> {
        let request_id = self
            .command_progress
            .as_ref()
            .ok_or_else(|| anyhow!("progress has no active command coordinate"))?;
        if observations.len() != 1 || !self.early_command_observations.is_empty() {
            bail!("command progress must contain one unique lifecycle observation");
        }
        let body = json!({"events":[],"session_observations":observations});
        let digest = ryeos_state::objects::canonical_value_digest(&body)?;
        let mut events = self
            .events
            .lock()
            .map_err(|_| anyhow!("event queue is poisoned"))?;
        if events
            .command_progress
            .as_ref()
            .is_some_and(|progress| !progress.acknowledged)
        {
            bail!("previous command progress has not been acknowledged");
        }
        events.command_progress = Some(CommandProgressBarrier {
            request_id: request_id.clone(),
            digest,
            acknowledged: false,
            deadline: MonotonicDeadline::after(OBSERVATION_ACK_TIMEOUT),
        });
        self.early_command_observations = observations.to_vec();
        self.control_results
            .try_send((request_id.clone(), Ok(WorkloadCommandOutput::Delta(body))))
            .map_err(|_| anyhow!("bounded command progress channel is unavailable"))
    }

    fn send_workload_invocation_result(
        &mut self,
        rpc_id: &Value,
        schema: &str,
        template: &ValueTemplate,
        outcome: ryeos_runtime::workload_client::WorkloadClientOutcome,
    ) -> Result<()> {
        let result = render_workload_invocation_result(template, outcome)?;
        self.validate_schema(schema, &result)?;
        self.send(
            &json!({"id":rpc_id,"result":result}),
            MonotonicDeadline::after(SERVER_REQUEST_REPLY_TIMEOUT),
        )
    }

    /// The bridge root templates read now.
    fn bridge_root(&self) -> Value {
        if let Some(paused) = self.paused_bridge_root() {
            return paused;
        }
        self.held_turn
            .current()
            .map_or_else(idle_bridge_root, |turn| turn.bridge_root())
    }

    /// Reconcile the held turn with the lifecycle edges one rule produced. A
    /// start edge must name the held turn, or `own_turn` when a turn-starting
    /// route reports its own turn after that turn already ended; it marks the
    /// start as observed. An end edge must name the held turn and releases it.
    fn apply_turn_edges(&mut self, observations: &[Value], own_turn: Option<&str>) -> Result<()> {
        let mismatch = |reason: &str| -> Result<()> {
            Err(anyhow::Error::new(RefusalClass::TurnEdgeMismatch).context(reason.to_owned()))
        };
        let mut held = self.held_turn.lock();
        for observation in observations {
            if observation.get("kind").and_then(Value::as_str) != Some("state") {
                continue;
            }
            let text = |field: &str| observation.get(field).and_then(Value::as_str);
            match (text("expected"), text("next")) {
                (Some("idle"), Some("turn_running")) => {
                    let named = text("turn_id");
                    match held.as_mut() {
                        Some(turn) if named == Some(turn.turn_id.as_str()) => {
                            turn.start_observed = true;
                        }
                        _ if named.is_some() && named == own_turn => {}
                        _ => return mismatch("a turn start edge names no turn the bridge holds"),
                    }
                }
                (Some("turn_running"), Some("idle")) => {
                    let named = text("completed_turn_id");
                    if named.is_none() || held.as_ref().map(|turn| turn.turn_id.as_str()) != named {
                        return mismatch("a turn end edge names no turn the bridge holds");
                    }
                    *held = None;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Release a turn minted for a request whose start edge never left the
    /// bridge, because the request failed before the worker started it.
    fn release_unobserved_turn(&mut self, minted: Option<&str>) {
        let mut held = self.held_turn.lock();
        if held
            .as_ref()
            .is_some_and(|turn| Some(turn.turn_id.as_str()) == minted && !turn.start_observed)
        {
            *held = None;
        }
    }

    /// Record the worker's own id for the held turn from an evaluated payload's
    /// `upstream_turn_id`, and refuse a payload whose id differs from the one
    /// first recorded for this turn.
    fn check_upstream_turn_id(&mut self, payload: &Value) -> Result<()> {
        let Some(upstream) = payload
            .get("upstream_turn_id")
            .filter(|value| !value.is_null())
        else {
            return Ok(());
        };
        let upstream = upstream
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 256)
            .ok_or_else(|| anyhow!("the worker's own turn id is not bounded text"))?;
        let mut held = self.held_turn.lock();
        let Some(turn) = held.as_mut() else {
            return Err(anyhow::Error::new(RefusalClass::TurnEdgeMismatch)
                .context("the worker reported a turn id of its own while no turn runs"));
        };
        match turn.upstream_turn_id.as_deref() {
            None => turn.upstream_turn_id = Some(upstream.to_owned()),
            Some(recorded) if recorded == upstream => {}
            Some(_) => {
                return Err(anyhow::Error::new(RefusalClass::UpstreamTurnIdChanged)
                    .context("the worker's own turn id changed within one turn"));
            }
        }
        Ok(())
    }

    /// End the turn a paused approval arrived in, typed `approval_paused`
    /// under its minted id. The worker was sent the `expire` reply and may
    /// still be running that turn: it is kept as the paused turn, whose
    /// events are absorbed until the worker ends it.
    fn end_turn_for_pause(&mut self, context: &Value) {
        let arrived_in = context.pointer("/bridge/turn_id").and_then(Value::as_str);
        let Some(turn) = self
            .held_turn
            .current()
            .filter(|turn| Some(turn.turn_id.as_str()) == arrived_in)
        else {
            return;
        };
        if end_held_turn(&self.held_turn, &self.events, APPROVAL_PAUSED) {
            self.paused_turn = Some(turn);
        }
    }

    /// The bridge root while a paused turn is still running in the worker:
    /// the paused turn's ids, so its events can be told apart.
    fn paused_bridge_root(&self) -> Option<Value> {
        if self.held_turn.lock().is_some() {
            return None;
        }
        self.paused_turn.as_ref().map(|turn| {
            let mut root = json!({"turn":"paused","turn_id":turn.turn_id});
            if let Some(upstream) = &turn.upstream_turn_id {
                root["upstream_turn_id"] = Value::String(upstream.clone());
            }
            root
        })
    }

    /// Absorb one event of the paused turn: RyeOS already ended that turn, so
    /// nothing of it is forwarded. An end edge naming it releases the paused
    /// turn. Returns whether the event belonged to the paused turn.
    fn absorb_paused_turn_event(&mut self, payload: &Value, observations: &[Value]) -> bool {
        let Some(turn) = self.paused_turn.as_ref() else {
            return false;
        };
        if self.held_turn.lock().is_some() {
            return false;
        }
        let names_turn = |value: Option<&Value>| value.is_some_and(|value| !value.is_null());
        let edges = observations
            .iter()
            .filter(|observation| observation.get("kind").and_then(Value::as_str) == Some("state"))
            .collect::<Vec<_>>();
        if !names_turn(payload.get("turn_id"))
            && !names_turn(payload.get("upstream_turn_id"))
            && edges.is_empty()
        {
            return false;
        }
        let ended = edges.iter().any(|edge| {
            edge.get("next").and_then(Value::as_str) == Some("idle")
                && edge.get("completed_turn_id").and_then(Value::as_str)
                    == Some(turn.turn_id.as_str())
        });
        if ended {
            self.paused_turn = None;
        }
        true
    }

    /// Arm a person's late accept of a paused approval for the first turn
    /// that starts after this. Refused while a turn runs, while the paused
    /// turn is still running, or beside another armed accept.
    fn arm_paused_accept(&mut self, control: &Map<String, Value>) -> Result<Value> {
        require_exact_keys(
            control,
            &[
                "kind",
                "approval_id",
                "request_digest",
                "method",
                "match_digest",
                "review_digest",
                "reply_digest",
                "worker_option_label",
                "decision_digest",
            ],
        )?;
        let digest = |key: &str| {
            control
                .get(key)
                .and_then(Value::as_str)
                .filter(|digest| lillux::valid_hash(digest))
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("paused accept has no canonical {key}"))
        };
        let text = |key: &str| {
            control
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 256)
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("paused accept has no bounded {key}"))
        };
        let method = text("method")?;
        let rule = self
            .profile
            .server_requests
            .iter()
            .find(|rule| rule.method == method)
            .ok_or_else(|| anyhow!("paused accept names no admitted server-request rule"))?;
        if rule.on_expiry != ExpiryAction::Pause {
            bail!("paused accept names a rule that does not pause");
        }
        let review_digest = match control.get("review_digest") {
            None | Some(Value::Null) => None,
            Some(_) => Some(digest("review_digest")?),
        };
        if rule.review_content.is_some() != review_digest.is_some() {
            bail!("paused accept review digest contradicts its rule");
        }
        let worker_option_label = text("worker_option_label")?;
        validate_worker_option_label(&worker_option_label)?;
        if self.held_turn.lock().is_some()
            || self.paused_turn.is_some()
            || self.paused_accept.is_some()
        {
            return Err(
                anyhow::Error::new(RefusalClass::PausedAcceptNotArmable).context(
                    "paused_accept_not_armable: a late accept is armed only while no turn runs and no other accept is armed",
                ),
            );
        }
        self.paused_accept = Some(PausedAccept {
            approval_id: text("approval_id")?,
            request_digest: digest("request_digest")?,
            method,
            match_digest: digest("match_digest")?,
            review_digest,
            reply_digest: digest("reply_digest")?,
            worker_option_label,
            decision_digest: digest("decision_digest")?,
            turn_id: None,
        });
        Ok(json!({"armed":true}))
    }

    /// The decision fact the next turn carries: the armed late accept, when no
    /// turn has taken it yet. Its fields are RyeOS's own record of the
    /// decision and the worker's label from the signed profile; nothing in it
    /// comes from a worker's message.
    fn pending_decision_fact(&mut self) -> Result<Option<Value>> {
        self.settle_paused_accept()?;
        Ok(self
            .paused_accept
            .as_ref()
            .filter(|accept| accept.turn_id.is_none())
            .map(|accept| {
                json!({
                    "kind":"ryeos.approval_decision",
                    "approval_id":accept.approval_id,
                    "request_digest":accept.request_digest,
                    "decision":"accept",
                    "worker_option_label":accept.worker_option_label,
                })
            }))
    }

    /// Bind an armed accept to the turn just minted, when it is the first turn
    /// since arming; lapse one bound to an earlier turn.
    fn bind_paused_accept(&mut self, minted: &str) -> Result<()> {
        self.settle_paused_accept()?;
        if let Some(accept) = self.paused_accept.as_mut()
            && accept.turn_id.is_none()
        {
            accept.turn_id = Some(minted.to_owned());
        }
        Ok(())
    }

    /// Lapse an armed accept whose turn has ended, typed, once.
    fn settle_paused_accept(&mut self) -> Result<()> {
        let held = self.held_turn.current().map(|turn| turn.turn_id);
        let lapsed = self.paused_accept.as_ref().is_some_and(|accept| {
            accept
                .turn_id
                .as_ref()
                .is_some_and(|turn| held.as_ref() != Some(turn))
        });
        if !lapsed {
            return Ok(());
        }
        let accept = self
            .paused_accept
            .take()
            .ok_or_else(|| anyhow!("armed accept disappeared"))?;
        self.push_event(json!({
            "event_type":"approval.paused_accept_lapsed",
            "payload":{
                "approval_id":accept.approval_id,
                "decision_digest":accept.decision_digest,
                "turn_id":accept.turn_id,
            }
        }))
    }

    /// Deliver an armed late accept to a request that exactly re-asks the
    /// paused one, in the accept's turn: same method, same match digest, the
    /// newest review content equal to what the approver saw, an accept the
    /// rule still allows for this request, and an accept reply whose digest
    /// and label are the ones bound. The accept is consumed before the reply
    /// is sent, so it is delivered at most once. Returns whether it was.
    fn deliver_paused_accept(
        &mut self,
        rule: &ServerRequestRule,
        context: &Value,
        replies: &FixedApprovalReplies,
    ) -> Result<bool> {
        self.settle_paused_accept()?;
        let Some(accept) = self.paused_accept.as_ref() else {
            return Ok(false);
        };
        let held = self.held_turn.current().map(|turn| turn.turn_id);
        let message = context
            .get("message")
            .ok_or_else(|| anyhow!("re-request context has no message"))?;
        let match_digest = request_match_digest(rule, message)?;
        let review_matches = match &rule.review_content {
            None => accept.review_digest.is_none(),
            Some(review) => {
                let current = review_item(review, context)
                    .and_then(|item| self.current_review_digest(review, &item));
                current.is_some() && current == accept.review_digest
            }
        };
        let exact = accept.turn_id.is_some()
            && accept.turn_id == held
            && accept.method == rule.method
            && accept.match_digest == match_digest
            && review_matches
            && approval_accept_allowed(rule, context)
            && replies.accept.reply_digest == accept.reply_digest
            && replies.accept.worker_option_label == accept.worker_option_label;
        if !exact {
            return Ok(false);
        }
        let accept = self
            .paused_accept
            .take()
            .ok_or_else(|| anyhow!("armed accept disappeared"))?;
        let request_id = message
            .get("id")
            .cloned()
            .ok_or_else(|| anyhow!("re-request has no id"))?;
        self.deliver_server_request_response(&request_id, rule, &replies.accept.reply)?;
        self.push_event(json!({
            "event_type":"approval.paused_accept_delivered",
            "payload":{
                "approval_id":accept.approval_id,
                "decision_digest":accept.decision_digest,
                "request_id":request_id,
                "request_digest":ryeos_state::objects::canonical_value_digest(message)?,
                "match_digest":match_digest,
                "review_digest":accept.review_digest,
                "reply_digest":accept.reply_digest,
                "worker_option_label":accept.worker_option_label,
                "turn_id":accept.turn_id,
            }
        }))?;
        Ok(true)
    }

    /// End the held turn typed because the session failed while it ran.
    fn fail_running_turn(&mut self, code: &str) {
        end_held_turn(&self.held_turn, &self.events, code);
    }

    fn push_event(&mut self, event: Value) -> Result<()> {
        self.push_sequenced_event(event).map(drop)
    }

    /// Record the digest of the reviewable content a durable event delivers,
    /// for each server-request rule that reviews events of this type. A
    /// payload whose content is null (absent, or over its bound) clears it.
    fn note_review_content(&mut self, event_type: &str, payload: &Value) -> Result<()> {
        for review in self
            .profile
            .server_requests
            .iter()
            .filter_map(|rule| rule.review_content.as_ref())
            .filter(|review| review.event_type == event_type)
        {
            let Some(item) = payload
                .pointer(&review.event_item_pointer)
                .and_then(Value::as_str)
                .filter(|item| !item.is_empty() && item.len() <= 256)
            else {
                continue;
            };
            let key = (event_type.to_owned(), item.to_owned());
            match payload
                .pointer(&review.content_pointer)
                .filter(|content| !content.is_null())
            {
                Some(content) => {
                    if !self.review_digests.contains_key(&key)
                        && self.review_digests.len() >= MAX_EVENTS
                    {
                        bail!("structured-session reviewable content bound is exhausted");
                    }
                    let digest = ryeos_state::objects::canonical_value_digest(content)?;
                    self.review_digests.insert(key, digest);
                }
                None => {
                    self.review_digests.remove(&key);
                }
            }
        }
        Ok(())
    }

    /// The digest of the newest reviewable content delivered for one item.
    fn current_review_digest(&self, review: &ReviewContent, item: &str) -> Option<String> {
        self.review_digests
            .get(&(review.event_type.clone(), item.to_owned()))
            .cloned()
    }

    /// Queues one event and returns the observation sequence it will carry.
    fn push_sequenced_event(&mut self, event: Value) -> Result<u64> {
        self.events
            .lock()
            .map_err(|_| anyhow!("structured-session event queue is poisoned"))?
            .push(event)
    }
}

/// What a notification selected: the one rule that maps it, or the one
/// ignored entry that drops it.
enum SelectedNotification<'a> {
    Rule(&'a NotificationRule),
    Ignored(&'a IgnoredNotification),
}

/// Select what handles a notification: among the rules and ignored entries
/// for its method, the one whose discriminator holds. Nothing for the method
/// is an unknown notification and nothing holding is an unmapped one. More
/// than one holding cannot pass the loader's disjointness proof, and is
/// refused here as well.
fn select_notification<'a>(
    rules: &'a [NotificationRule],
    ignored: &'a [IgnoredNotification],
    method: &str,
    context: &Value,
) -> Result<SelectedNotification<'a>> {
    let rules: Vec<&NotificationRule> = rules.iter().filter(|rule| rule.method == method).collect();
    let ignored: Vec<&IgnoredNotification> = ignored
        .iter()
        .filter(|entry| entry.method == method)
        .collect();
    if rules.is_empty() && ignored.is_empty() {
        return Err(
            anyhow::Error::new(RefusalClass::UnknownNotification).context(format!(
                "unknown structured-session notification `{method}`"
            )),
        );
    }
    let rules: Vec<&NotificationRule> = rules
        .into_iter()
        .filter(|rule| predicates_hold(&rule.when, context))
        .collect();
    let ignored: Vec<&IgnoredNotification> = ignored
        .into_iter()
        .filter(|entry| predicates_hold(&entry.when, context))
        .collect();
    match (rules.as_slice(), ignored.as_slice()) {
        ([rule], []) => Ok(SelectedNotification::Rule(rule)),
        ([], [entry]) => Ok(SelectedNotification::Ignored(entry)),
        ([], []) => Err(anyhow::Error::new(RefusalClass::UnmappedNotification).context(format!(
            "nothing for structured-session notification `{method}` selects this message"
        ))),
        _ => Err(anyhow::Error::new(RefusalClass::AmbiguousNotification).context(format!(
            "more than one rule for structured-session notification `{method}` selects this message"
        ))),
    }
}

/// Bind a request field that names the current turn: the caller's value must
/// be the id the bridge minted for the held turn, and the worker is sent the
/// bridge value the rule points at instead.
fn bind_current_turn(rule: &CurrentTurnRule, bridge: &Value, params: &mut Value) -> Result<()> {
    let not_current = |reason: &str| -> Result<()> {
        Err(anyhow::Error::new(RefusalClass::TurnIdNotCurrent).context(reason.to_owned()))
    };
    let object = params
        .as_object_mut()
        .ok_or_else(|| anyhow!("structured-session route payload must be an object"))?;
    let held = bridge.get("turn_id").and_then(Value::as_str);
    let names_held =
        held.is_some() && object.get(&rule.request_field).and_then(Value::as_str) == held;
    if !names_held {
        return not_current("the request does not name the turn the bridge holds");
    }
    let Some(sent) = rule
        .send
        .strip_prefix("/bridge")
        .and_then(|pointer| bridge.pointer(pointer))
        .filter(|value| value.is_string())
        .cloned()
    else {
        return not_current("the worker has not reported its own id for the current turn");
    };
    object.insert(rule.request_field.clone(), sent);
    Ok(())
}

/// The pushed event for one durable notification. Only a result-marked
/// notification carries the `result` flag, so every other event keeps its
/// exact prior shape.
fn notification_event(rule: &NotificationRule, payload: Value, observations: Vec<Value>) -> Value {
    let mut event = json!({
        "event_type":rule.event_type,
        "payload":payload,
        "session_observations":observations
    });
    if rule.result {
        event["result"] = Value::Bool(true);
    }
    event
}

fn render_workload_invocation_result(
    template: &ValueTemplate,
    outcome: ryeos_runtime::workload_client::WorkloadClientOutcome,
) -> Result<Value> {
    use ryeos_runtime::workload_client::WorkloadClientOutcome;
    let success = outcome.succeeded();
    let result = match outcome {
        WorkloadClientOutcome::Dispatched { response } => response.result,
        // This client never sends a collect; a collected child is rendered as
        // data and never counts as an execution success.
        WorkloadClientOutcome::Collected { child } => serde_json::to_value(child)?,
        WorkloadClientOutcome::Failed {
            code,
            message,
            retryable,
        } => json!({"code":code,"message":message,"retryable":retryable}),
    };
    match evaluate_template(
        template,
        &json!({"outcome":{"success":success,"result":result}}),
    ) {
        Ok(response) => Ok(response),
        // The child may already have committed. A presentation-byte refusal
        // must neither kill the parent session nor imply it is safe to rerun.
        // Keep the authoritative result in its ordinary execution owner.
        Err(_) => evaluate_template(
            template,
            &json!({"outcome":{
                "success":false,
                "result":{"code":"result-unavailable","retryable":false,
                    "execution_may_have_completed":true}
            }}),
        ),
    }
}

fn invocation_identity_matches(required: &BTreeMap<String, Value>, context: &Value) -> bool {
    required
        .iter()
        .all(|(pointer, expected)| context.pointer(pointer).unwrap_or(&Value::Null) == expected)
}

/// Forget an expired approval as soon as RyeOS has acknowledged the
/// observation batch carrying its expiry event, and never before. Until then
/// the daemon may still hold the approval as pending and deliver a late
/// decision, which gets the typed `expired` outcome. After it, RyeOS has
/// recorded the expiry: a decision it reserved earlier that arrives now gets
/// the typed `absent` outcome, which RyeOS explains from that recorded expiry.
fn prune_expired_server_requests(
    expired: &mut VecDeque<ExpiredServerRequest>,
    acknowledged_through: u64,
) -> Result<()> {
    while expired
        .front()
        .is_some_and(|entry| entry.event_sequence <= acknowledged_through)
    {
        expired.pop_front();
    }
    if expired.len() > MAX_UNACKNOWLEDGED_EXPIRED_SERVER_REQUESTS {
        bail!("unacknowledged approval expiries exceed the observation backlog bound");
    }
    Ok(())
}

fn approval_expired_event(
    rule: &ServerRequestRule,
    context: &Value,
    expire: &FixedApprovalReply,
) -> Result<Value> {
    let message = context
        .get("message")
        .ok_or_else(|| anyhow!("approval expiry context has no pending message"))?;
    let request_id = message
        .get("id")
        .filter(|value| !value.is_null())
        .ok_or_else(|| anyhow!("expired approval has no request id"))?;
    let request_digest = ryeos_state::objects::canonical_value_digest(message)?;
    let upstream_session_id = context
        .pointer(&rule.correlation.upstream_session_pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| anyhow!("expired approval lost its upstream-session correlation"))?;
    let operation_id = context
        .pointer(&rule.correlation.operation_pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| anyhow!("expired approval lost its operation correlation"))?;
    Ok(json!({
        "event_type":"approval.expired",
        "payload":{
            "request_id":request_id,
            "operation_class":rule.operation_class,
            "upstream_session_id":upstream_session_id,
            "operation_id":operation_id,
            "request_digest":request_digest,
            "reply_digest":expire.reply_digest,
            "worker_option_label":expire.worker_option_label,
            "worker_option_scope":expire.worker_option_scope.as_str()
        }
    }))
}

/// The event a pausing rule's expiry records: the expiry's own fields, the
/// option set and the match digest a later accept is bound to, the newest
/// reviewable content digest when the rule delivers it separately, and the
/// rule's declared pause lifetime. Only digests and labels leave the bridge.
fn approval_paused_event(
    rule: &ServerRequestRule,
    context: &Value,
    replies: &FixedApprovalReplies,
    review_digest: Option<String>,
) -> Result<Value> {
    let message = context
        .get("message")
        .ok_or_else(|| anyhow!("approval pause context has no pending message"))?;
    let mut event = approval_expired_event(rule, context, &replies.expire)?;
    event["event_type"] = json!("approval.paused");
    let payload = event["payload"]
        .as_object_mut()
        .ok_or_else(|| anyhow!("approval pause payload is not an object"))?;
    payload.insert(
        "match_digest".to_owned(),
        json!(request_match_digest(rule, message)?),
    );
    payload.insert(
        "option_set_digest".to_owned(),
        json!(replies.option_set_digest),
    );
    payload.insert("review_digest".to_owned(), json!(review_digest));
    payload.insert(
        "pause_lifetime_seconds".to_owned(),
        json!(rule.pause_lifetime_seconds),
    );
    payload.insert("method".to_owned(), json!(rule.method));
    Ok(event)
}

/// The digest a re-request must match to receive a late accept: the whole
/// request with only the rule's declared transport fields removed.
fn request_match_digest(rule: &ServerRequestRule, message: &Value) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(
        &ryeos_engine::structured_session_profile::request_match_value(
            message,
            &rule.match_exclude_pointers,
        ),
    )
}

fn require_successful_internal_route(result: &Value, stage: &str) -> Result<()> {
    let response = result
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("internal recovery {stage} route omitted its response"))?;
    if response.get("error").is_some_and(|value| !value.is_null()) {
        bail!("structured workload rejected internal recovery {stage} route");
    }
    Ok(())
}

impl EventQueue {
    fn acknowledge_command_progress(
        &mut self,
        request_id: &str,
        digest: Option<&str>,
    ) -> Result<()> {
        let pending = self
            .command_progress
            .as_mut()
            .ok_or_else(|| anyhow!("unsolicited command progress acknowledgement"))?;
        if pending.acknowledged
            || pending.request_id != request_id
            || digest != Some(pending.digest.as_str())
        {
            bail!("command progress acknowledgement contradicts its exact request/batch");
        }
        pending.acknowledged = true;
        Ok(())
    }
    fn acknowledge_observations(&mut self, through_sequence: u64) -> Result<()> {
        if through_sequence < self.acknowledged_through || through_sequence > self.pushed_through {
            bail!("observation acknowledgement is outside the pushed event sequence");
        }
        self.acknowledged_through = through_sequence;
        Ok(())
    }

    fn push(&mut self, event: Value) -> Result<u64> {
        if self.events.len() >= MAX_EVENTS {
            bail!("structured workload event backlog is exhausted");
        }
        let bytes = serde_json::to_vec(&event)?.len();
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| anyhow!("event byte accounting overflow"))?;
        if self.bytes > 8 * 1024 * 1024 {
            bail!("structured-session event backlog byte ceiling is exhausted");
        }
        let sequence = self
            .pushed_through
            .checked_add(1)
            .ok_or_else(|| anyhow!("observation sequence overflow"))?;
        self.events.push_back(event);
        self.pushed_through = sequence;
        Ok(sequence)
    }

    fn take_batch(
        &mut self,
        event_limit: usize,
        first_sequence: u64,
        previous_digest: Option<&str>,
    ) -> Result<Option<(Value, u64, String)>> {
        // The independent pushed-event channel must not outrun an earlier
        // request-correlated lifecycle commit (for example fast completion).
        if self
            .command_progress
            .as_ref()
            .is_some_and(|progress| !progress.acknowledged)
        {
            return Ok(None);
        }
        if self.events.is_empty() {
            return Ok(None);
        }
        let mut events = Vec::new();
        let mut observations = Vec::new();
        let mut accepted: Option<(Value, u64, String)> = None;
        for queued in self.events.iter().take(event_limit) {
            let mut event = queued.clone();
            observations.extend(
                event
                    .as_object_mut()
                    .and_then(|object| object.remove("session_observations"))
                    .and_then(|value| value.as_array().cloned())
                    .unwrap_or_default(),
            );
            events.push(event);
            let count = u64::try_from(events.len())?;
            let through_sequence = first_sequence
                .checked_add(count - 1)
                .ok_or_else(|| anyhow!("observation sequence overflow"))?;
            let mut body = json!({
                "first_sequence": first_sequence,
                "count": count,
                "previous_digest": previous_digest,
                "events": events,
                "session_observations": observations,
            });
            let digest = ryeos_state::objects::canonical_value_digest(&body)?;
            body.as_object_mut()
                .expect("observation batch is an object")
                .insert("batch_digest".to_owned(), Value::String(digest.clone()));
            if serde_json::to_vec(&body)?.len()
                > ryeos_state::objects::MAX_STRUCTURED_OBSERVATION_BATCH_BYTES
            {
                if accepted.is_none() {
                    bail!(
                        "one structured-session event exceeds the observation batch byte ceiling"
                    );
                }
                break;
            }
            accepted = Some((body, through_sequence, digest));
        }
        let accepted_count = accepted
            .as_ref()
            .and_then(|(body, _, _)| body.get("count"))
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("observation batch selection produced no event"))?;
        for _ in 0..usize::try_from(accepted_count)? {
            let event = self
                .events
                .pop_front()
                .ok_or_else(|| anyhow!("observation event queue changed during selection"))?;
            self.bytes = self.bytes.saturating_sub(serde_json::to_vec(&event)?.len());
        }
        Ok(accepted)
    }
}

fn evaluate_observations(rules: &[ObservationRule], context: &Value) -> Result<Vec<Value>> {
    let mut output = Vec::new();
    for rule in rules {
        if rule
            .when
            .iter()
            .all(|predicate| context.pointer(&predicate.pointer) == Some(&predicate.equals))
        {
            output.push(evaluate_template(&rule.value, context)?);
        }
    }
    Ok(output)
}

fn evaluate_template(template: &ValueTemplate, context: &Value) -> Result<Value> {
    match template {
        ValueTemplate::Literal { value } => Ok(value.clone()),
        ValueTemplate::Pointer {
            pointer,
            optional,
            max_string_bytes,
        } => match context.pointer(pointer) {
            Some(value) => {
                validate_template_value(value, *max_string_bytes)?;
                Ok(value.clone())
            }
            None if *optional => Ok(Value::Null),
            None => bail!("structured-session mapping pointer `{pointer}` is absent"),
        },
        ValueTemplate::Object { fields } => fields
            .iter()
            .map(|(key, value)| Ok((key.clone(), evaluate_template(value, context)?)))
            .collect::<Result<Map<String, Value>>>()
            .map(Value::Object),
        ValueTemplate::Array { values } => values
            .iter()
            .map(|value| evaluate_template(value, context))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        ValueTemplate::Digest { pointer } => {
            let value = context.pointer(pointer).ok_or_else(|| {
                anyhow!("structured-session digest pointer `{pointer}` is absent")
            })?;
            Ok(Value::String(ryeos_state::objects::canonical_value_digest(
                value,
            )?))
        }
        ValueTemplate::JsonString { pointer, max_bytes } => {
            let value = context
                .pointer(pointer)
                .ok_or_else(|| anyhow!("JSON string mapping pointer is absent"))?;
            let encoded = lillux::canonical_json(value)?;
            if encoded.len() > *max_bytes {
                bail!("JSON string mapping exceeds its admitted byte bound");
            }
            Ok(Value::String(encoded))
        }
        ValueTemplate::Bounded { pointer, max_bytes } => {
            let value = context.pointer(pointer).ok_or_else(|| {
                anyhow!("structured-session bounded pointer `{pointer}` is absent")
            })?;
            if lillux::canonical_json(value)?.len() > *max_bytes {
                return Ok(Value::Null);
            }
            Ok(value.clone())
        }
    }
}

fn validate_template_value(value: &Value, max_string_bytes: usize) -> Result<()> {
    fn visit(value: &Value, depth: usize, strings: &mut usize, max: usize) -> Result<()> {
        if depth > 32 {
            bail!("structured-session mapped value exceeds nesting bound");
        }
        match value {
            Value::String(value) => {
                *strings = strings
                    .checked_add(value.len())
                    .ok_or_else(|| anyhow!("mapped string byte count overflow"))?;
                if *strings > max {
                    bail!("structured-session mapped strings exceed byte bound");
                }
            }
            Value::Array(values) => {
                if values.len() > 4096 {
                    bail!("structured-session mapped array exceeds element bound");
                }
                for value in values {
                    visit(value, depth + 1, strings, max)?;
                }
            }
            Value::Object(values) => {
                if values.len() > 4096 {
                    bail!("structured-session mapped object exceeds field bound");
                }
                for value in values.values() {
                    visit(value, depth + 1, strings, max)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    visit(value, 0, &mut 0, max_string_bytes)
}

fn read_app_server(
    output: impl Read,
    sender: SyncSender<Result<Value, String>>,
) -> WorkloadReaderExit {
    let mut reader = BufReader::new(output);
    loop {
        let mut line = Vec::new();
        match (&mut reader)
            .take((MAX_APP_SERVER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(0) => {
                let _ = sender.send(Err("structured workload stdout closed".to_owned()));
                return WorkloadReaderExit::OutputClosed;
            }
            Ok(_) if line.len() > MAX_APP_SERVER_LINE_BYTES => {
                let _ = sender.send(Err("structured workload line exceeds bound".to_owned()));
                return WorkloadReaderExit::OutputLimitExceeded;
            }
            Ok(_) => {
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                let message = serde_json::from_slice(&line)
                    .map_err(|error| format!("invalid structured workload JSON: {error}"));
                if sender.send(message).is_err() {
                    return WorkloadReaderExit::ReceiverClosed;
                }
            }
            Err(error) => {
                let _ = sender.send(Err(format!("read structured workload stdout: {error}")));
                return WorkloadReaderExit::OutputReadFailed;
            }
        }
    }
}

/// Wait until the workload announces its signed loopback listener contract on
/// stdout.  The provider owns the prefix in its admitted profile; Core only
/// accepts a decimal port appended to that prefix and constructs an exact
/// loopback endpoint.  A reader thread owns the pipe for its whole lifetime:
/// after reporting readiness it drains stdout, so a chatty workload cannot
/// deadlock on a full pipe.  Waiting for the first report is deadline-bounded.
fn wait_for_loopback_listening<R: Read + Send + 'static>(
    output: R,
    prefix: &str,
    deadline: MonotonicDeadline,
) -> Result<String> {
    let prefix = prefix.to_owned();
    let (announced, receiver) = sync_channel(1);
    lillux::task::spawn_host_task("ryeos-structured-session-http-stdout", move || {
        let mut reader = BufReader::new(output);
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = (&mut reader)
                .take((MAX_APP_SERVER_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line);
            let announcement = match read {
                Ok(0) => Err(
                    "structured workload stdout closed before announcing its listener".to_owned(),
                ),
                Ok(_) if line.len() > MAX_APP_SERVER_LINE_BYTES => {
                    Err("structured workload listening line exceeds its bound".to_owned())
                }
                Ok(_) => {
                    let text = String::from_utf8_lossy(&line);
                    let port = text.find(&prefix).and_then(|start| {
                        let port = text[start + prefix.len()..]
                            .trim_end()
                            .trim_end_matches(['\r', '\n'])
                            .trim();
                        (port.len() <= 5
                            && !port.is_empty()
                            && port.bytes().all(|byte| byte.is_ascii_digit()))
                        .then(|| format!("http://127.0.0.1:{port}"))
                    });
                    let Some(endpoint) = port else {
                        continue;
                    };
                    Ok(endpoint)
                }
                Err(error) => Err(format!(
                    "read structured workload listener announcement: {error}"
                )),
            };
            let ready = announcement.is_ok();
            if announced.send(announcement).is_err() {
                return;
            }
            if ready {
                drain_discard(reader);
                return;
            }
            return;
        }
    })
    .context("start bounded structured workload listener reader")?
    .detach();
    receiver
        .recv_timeout(deadline.remaining())
        .map_err(|error| {
            anyhow!("structured workload did not announce its loopback listener: {error}")
        })?
        .map_err(|error| anyhow!(error))
}

fn drain_discard(output: impl Read) {
    let mut reader = BufReader::new(output);
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// Read the workload's server-sent event stream and deliver each event into
/// the shared incoming channel using the stdio message envelopes: an event
/// whose type matches a server-request rule arrives as that pending request
/// (its operation pointer supplies the reply correlation id), everything
/// else arrives as a notification. Notification matching, schema checks and
/// fail-closed handling of unknown types stay in `route`.
fn read_http_events(
    client: reqwest::blocking::Client,
    base_url: String,
    authorization: String,
    event_path: String,
    event_type_pointer: String,
    event_properties_pointer: String,
    asks: Vec<(String, String)>,
    sender: SyncSender<Result<Value, String>>,
) {
    let deliver = |message: Result<Value, String>| {
        if sender.send(message).is_err() {
            return false;
        }
        true
    };
    let response = client
        .get(format!("{base_url}{event_path}"))
        .header("Accept", "text/event-stream")
        .header("Authorization", &authorization)
        .send();
    let mut response = match response {
        Ok(response) => response,
        Err(error) => {
            deliver(Err(format!(
                "open structured workload event stream: {error}"
            )));
            return;
        }
    };
    if !response.status().is_success() {
        deliver(Err(format!(
            "structured workload refused the event stream: {}",
            response.status()
        )));
        return;
    }
    let is_event_stream = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/event-stream"))
        });
    if !is_event_stream {
        deliver(Err(
            "structured workload event stream has no text/event-stream content type".to_owned(),
        ));
        return;
    }
    let mut reader = BufReader::new(&mut response);
    let mut event = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut reader)
            .take((MAX_APP_SERVER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(0) => {
                let message = if event.is_empty() {
                    "structured workload event stream closed"
                } else {
                    "structured workload event stream closed with an unterminated event"
                };
                deliver(Err(message.to_owned()));
                return;
            }
            Ok(_) if line.len() > MAX_APP_SERVER_LINE_BYTES => {
                deliver(Err(
                    "structured workload event line exceeds bound".to_owned()
                ));
                return;
            }
            Ok(_) => {
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                if line.is_empty() {
                    if event.is_empty() {
                        continue;
                    }
                    let decoded = match serde_json::from_slice::<Value>(&event) {
                        Ok(decoded) => decoded,
                        Err(error) => {
                            deliver(Err(format!(
                                "invalid structured workload event JSON: {error}"
                            )));
                            return;
                        }
                    };
                    let event_type = decoded
                        .pointer(&event_type_pointer)
                        .and_then(Value::as_str)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned);
                    let properties = decoded.pointer(&event_properties_pointer).cloned();
                    let (Some(event_type), Some(properties)) = (event_type, properties) else {
                        deliver(Err("structured workload event contradicts its admitted envelope projection".to_owned()));
                        return;
                    };
                    if let Some((_, pointer)) =
                        asks.iter().find(|(method, _)| *method == event_type)
                    {
                        let message = json!({"method": event_type, "params": properties});
                        let root = json!({"message": message});
                        let Some(id) = pointer
                            .strip_prefix("/message")
                            .and_then(|rest| root.pointer(rest))
                            .filter(|value| !value.is_null())
                        else {
                            deliver(Err(format!(
                                "structured workload ask `{event_type}` lacks its correlation id"
                            )));
                            return;
                        };
                        let ask = json!({"id": id, "method": event_type, "params": properties, "envelope": decoded});
                        if !deliver(Ok(ask)) {
                            return;
                        }
                    } else {
                        let notification = json!({"method": event_type, "params": properties, "envelope": decoded});
                        if !deliver(Ok(notification)) {
                            return;
                        }
                    }
                    event.clear();
                    continue;
                }
                if let Some(data) = line.strip_prefix(b"data: ") {
                    if event.len().saturating_add(data.len()) > MAX_APP_SERVER_LINE_BYTES {
                        deliver(Err(
                            "structured workload aggregate event exceeds bound".to_owned()
                        ));
                        return;
                    }
                    event.extend_from_slice(data);
                } else if line == b"data:" {
                    // An empty data frame still separates frames; nothing to append.
                } else if let Some(field) = line.strip_prefix(b"data:") {
                    if event.len().saturating_add(field.len()) > MAX_APP_SERVER_LINE_BYTES {
                        deliver(Err(
                            "structured workload aggregate event exceeds bound".to_owned()
                        ));
                        return;
                    }
                    event.extend_from_slice(field);
                }
            }
            Err(error) => {
                deliver(Err(format!(
                    "read structured workload event stream: {error}"
                )));
                return;
            }
        }
    }
}

fn validate_schema_from_map(
    schemas: &HashMap<String, Value>,
    identity: &str,
    value: &Value,
) -> Result<()> {
    let schema = schemas
        .get(identity)
        .ok_or_else(|| anyhow!("structured-session schema identity is not admitted"))?;
    let validator = jsonschema::validator_for(schema)
        .map_err(|error| anyhow!("compile admitted JSON schema `{identity}`: {error}"))?;
    if validator.validate(value).is_err() {
        let instance_digest = ryeos_state::objects::canonical_value_digest(value)?;
        // The class rides beneath the message, so the refusal still reads as
        // what was refused while the class stays reachable by downcast.
        return Err(anyhow::Error::new(RefusalClass::SchemaViolation).context(format!(
            "structured-session value failed schema `{identity}` (instance digest {instance_digest})"
        )));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn base64_standard(value: String) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(value)
}

/// Percent-encode one substituted path segment for unreserved characters
/// only, so an upstream session or permission id can never reshape the path.
fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn substitute_http_path(path: &str, substitutions: &[(String, String)]) -> Result<String> {
    let mut resolved = String::new();
    let mut remainder = path;
    while let Some(start) = remainder.find('{') {
        let end = remainder[start..]
            .find('}')
            .ok_or_else(|| anyhow!("structured-session HTTP path placeholder is unterminated"))?;
        resolved.push_str(&remainder[..start]);
        let name = &remainder[start + 1..start + end];
        let value = substitutions
            .iter()
            .find(|(placeholder, _)| placeholder == name)
            .map(|(_, value)| value.as_str())
            .ok_or_else(|| anyhow!("structured-session HTTP path placeholder is unbound"))?;
        resolved.push_str(&encode_path_segment(value));
        remainder = &remainder[start + end + 1..];
    }
    resolved.push_str(remainder);
    Ok(resolved)
}

/// Run the bounded HTTP executor. The receiver lock is held only while taking
/// the next job; actual network contact is concurrent and never blocks the
/// bridge's event/control loop.
fn http_request_worker(
    requests: Arc<Mutex<Receiver<HttpRequest>>>,
    sender: SyncSender<Result<Value, String>>,
) {
    loop {
        let request = match requests
            .lock()
            .expect("HTTP request receiver lock poisoned")
            .recv()
        {
            Ok(request) => request,
            Err(_) => return,
        };
        let result = perform_http_request(
            &request.client,
            &request.url,
            &request.method,
            &request.authorization,
            &request.body,
        );
        let delivered = match request.id {
            Some(id) => match result {
                Ok(result) => Ok(json!({"id": id, "result": result})),
                Err(error) => Ok(json!({"id": id, "error": {"message": error.to_string()}})),
            },
            None => match result {
                Ok(_) => continue,
                Err(error) => Err(format!(
                    "deliver structured workload server-request reply: {error}"
                )),
            },
        };
        if sender.send(delivered).is_err() {
            return;
        }
    }
}

/// Perform one bounded HTTP exchange with the loopback workload. Body
/// methods carry the admitted params as JSON; bodyless methods carry flat
/// scalar params as query entries. Empty and 204 responses settle as null
/// so asynchronous routes can complete through durable events.
fn perform_http_request(
    client: &reqwest::blocking::Client,
    url: &str,
    method: &str,
    authorization: &str,
    params: &Value,
) -> Result<Value> {
    let bodyless = matches!(method, "GET" | "DELETE");
    let mut request = client
        .request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|_| anyhow!("structured-session HTTP method is not canonical"))?,
            url,
        )
        .header("Authorization", authorization);
    if bodyless {
        if let Some(query) = params.as_object() {
            for (key, value) in query {
                let value = value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string());
                request = request.query(&[(key, value)]);
            }
        }
    } else {
        request = request.json(params);
    }
    let response = request
        .send()
        .with_context(|| format!("contact structured workload `{method} {url}`"))?;
    if !response.status().is_success() {
        bail!(
            "structured workload refused `{method} {url}` with {}",
            response.status()
        );
    }
    if matches!(response.status().as_u16(), 204) {
        return Ok(Value::Null);
    }
    let mut body = Vec::new();
    response
        .take((MAX_APP_SERVER_LINE_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .context("read structured workload HTTP response")?;
    if body.len() > MAX_APP_SERVER_LINE_BYTES {
        bail!("structured workload HTTP response exceeds its bound");
    }
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&body).context("decode structured workload HTTP response")
}

/// Extend each named route's `fixed_params` with the signed item's pins, before
/// any command is served. A pin that collides with a field the profile route
/// already fixes or fills is refused, never overridden; per-command
/// `apply_route_parameters` then refuses a caller that names a pinned field and
/// the merged request still passes the route's request schema.
fn extend_route_fixed_params(
    routes: &mut [RouteRule],
    item_params: &ryeos_engine::route_fixed_params::RouteFixedParams,
) -> Result<()> {
    for (route_id, fields) in item_params {
        let route = routes
            .iter_mut()
            .find(|route| &route.id == route_id)
            .ok_or_else(|| anyhow!("item route_fixed_params names undefined route `{route_id}`"))?;
        for (field, value) in fields {
            if route.fixed_params.contains_key(field) || route.workspace_fields.contains(field) {
                bail!("item route_fixed_params cannot override profile field `{field}`");
            }
            route.fixed_params.insert(field.clone(), value.clone());
        }
    }
    Ok(())
}

fn apply_route_parameters(route: &RouteRule, params: &mut Value, workspace: &str) -> Result<()> {
    let object = params
        .as_object_mut()
        .ok_or_else(|| anyhow!("structured-session route payload must be an object"))?;
    for field in &route.forbidden_fields {
        if object.contains_key(field) {
            bail!("structured-session route field `{field}` is not admitted");
        }
    }
    for field in &route.forbidden_non_null_fields {
        if object.get(field).is_some_and(|value| !value.is_null()) {
            bail!("structured-session route field `{field}` is not admitted");
        }
    }
    for field in route.fixed_params.keys().chain(&route.workspace_fields) {
        if object.contains_key(field) {
            bail!("structured-session route cannot override admitted field `{field}`");
        }
    }
    for (field, value) in &route.fixed_params {
        object.insert(field.clone(), value.clone());
    }
    for field in &route.workspace_fields {
        object.insert(field.clone(), Value::String(workspace.to_owned()));
    }
    Ok(())
}

fn prepare_session_binding(
    binding: Option<&SessionBindingRule>,
    bound_session_id: &Option<String>,
    params: &mut Value,
    inject_into_upstream_params: bool,
) -> Result<Option<String>> {
    let Some(binding) = binding else {
        return Ok(None);
    };
    let object = params
        .as_object_mut()
        .ok_or_else(|| anyhow!("structured-session route payload must be an object"))?;
    match binding.action {
        SessionBindingAction::BindNew => {
            if bound_session_id.is_some() {
                bail!("structured-session start is single-use for one bound session");
            }
            Ok(None)
        }
        SessionBindingAction::BindExpected => {
            if bound_session_id.is_some() {
                bail!("structured-session recovery cannot replace an existing binding");
            }
            let field = binding
                .request_field
                .as_deref()
                .ok_or_else(|| anyhow!("bind_expected route has no request field"))?;
            let expected = object
                .get(field)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| anyhow!("structured-session recovery has no expected session id"))?
                .to_owned();
            Ok(Some(expected))
        }
        SessionBindingAction::Require => {
            let bound = bound_session_id
                .as_deref()
                .ok_or_else(|| anyhow!("structured-session route requires a bound session"))?;
            let field = binding
                .request_field
                .as_deref()
                .ok_or_else(|| anyhow!("bound route has no request field"))?;
            if object
                .get(field)
                .is_some_and(|value| value.as_str() != Some(bound))
            {
                bail!("structured-session route attempted to target another session");
            }
            // Stdio uses the binding field in the upstream message. HTTP
            // routes address the bound session through their separately
            // admitted path projection; injecting it into vendor JSON would
            // violate a body schema that deliberately does not expose it.
            if inject_into_upstream_params {
                object.insert(field.to_owned(), Value::String(bound.to_owned()));
            }
            Ok(Some(bound.to_owned()))
        }
    }
}

fn settle_session_binding(
    binding: Option<&SessionBindingRule>,
    expected: Option<&str>,
    response: &Value,
    bound_session_id: &mut Option<String>,
) -> Result<()> {
    let Some(binding) = binding else {
        return Ok(());
    };
    if binding.action == SessionBindingAction::Require {
        return Ok(());
    }
    let pointer = binding
        .response_pointer
        .as_deref()
        .ok_or_else(|| anyhow!("session-binding route has no response pointer"))?;
    let observed = response
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("structured workload did not return a bound session id"))?;
    if expected.is_some_and(|expected| observed != expected) {
        bail!("structured workload recovery returned a different session id");
    }
    *bound_session_id = Some(observed.to_owned());
    Ok(())
}

fn approval_accept_allowed(rule: &ServerRequestRule, context: &Value) -> bool {
    !rule.deny_only
        && !rule.permission_delta_fields.iter().any(|pointer| {
            context
                .pointer(pointer)
                .is_none_or(|value| !value.is_null())
        })
        && rule.required_review_fields.iter().all(|pointer| {
            context.pointer(pointer).is_some_and(|value| match value {
                Value::String(value) => !value.trim().is_empty(),
                Value::Array(value) => !value.is_empty(),
                Value::Null => false,
                _ => true,
            })
        })
}

fn require_exact_keys(object: &Map<String, Value>, allowed: &[&str]) -> Result<()> {
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        bail!("unknown structured-session request field `{key}`");
    }
    Ok(())
}

fn canonical_id(value: &Value) -> Result<String> {
    if !value.is_string() && !value.is_number() {
        bail!("JSON-RPC id must be a string or number");
    }
    serde_json::to_string(value).context("encode JSON-RPC id")
}

fn required_env(name: &str) -> Result<String> {
    let value = std::env::var(name).with_context(|| format!("missing environment {name}"))?;
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        bail!("environment {name} is not canonical and bounded");
    }
    Ok(value)
}

fn optional_env(name: &str) -> Result<Option<String>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    let value = value
        .into_string()
        .map_err(|_| anyhow!("environment {name} is not valid UTF-8"))?;
    if value.is_empty() || value.len() > 128 * 1024 || value.chars().any(char::is_control) {
        bail!("environment {name} is not canonical and bounded");
    }
    Ok(Some(value))
}

fn require_absolute_normalized(label: &str, value: &str) -> Result<()> {
    let path = std::path::Path::new(value);
    if !path.is_absolute()
        || path.components().enumerate().any(|(index, component)| {
            !matches!(
                (index, component),
                (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
            )
        })
    {
        bail!("{label} must be an absolute normalized path");
    }
    Ok(())
}

fn validate_incoming_frame(frame: &Frame) -> Result<()> {
    if frame.protocol != WIRE_PROTOCOL || frame.version != WIRE_VERSION {
        bail!("RyeOS dedicated-session wire identity mismatch");
    }
    match frame.kind {
        FrameKind::Request | FrameKind::Control
            if frame.request_id.as_deref().is_some_and(|id| !id.is_empty())
                && frame.body.is_some() =>
        {
            Ok(())
        }
        FrameKind::Cancel
            if frame.request_id.as_deref().is_some_and(|id| !id.is_empty())
                && frame.body.is_none() =>
        {
            Ok(())
        }
        FrameKind::ObservationAck if frame.body.is_some() => Ok(()),
        _ => bail!("daemon sent an invalid frame shape"),
    }
}

fn read_session_frames(
    mut stream: lillux::InheritedDuplexChannel,
    sender: SyncSender<std::result::Result<Frame, String>>,
) {
    loop {
        let frame = read_frame(&mut stream).map_err(|error| format!("{error:#}"));
        let terminal = frame.is_err();
        if sender.send(frame).is_err() || terminal {
            return;
        }
    }
}

fn read_frame(stream: &mut lillux::InheritedDuplexChannel) -> Result<Frame> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .context("read RyeOS frame length")?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        bail!("RyeOS frame exceeds bound");
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .context("read RyeOS frame body")?;
    serde_json::from_slice(&body).context("decode RyeOS frame")
}

fn write_frame(stream: &mut lillux::InheritedDuplexChannel, frame: &Frame) -> Result<()> {
    let encoded = serde_json::to_vec(frame).context("encode RyeOS frame")?;
    if encoded.is_empty() || encoded.len() > MAX_FRAME_BYTES {
        bail!("RyeOS output frame exceeds bound");
    }
    stream.write_all(&(encoded.len() as u32).to_be_bytes())?;
    stream.write_all(&encoded)?;
    stream.flush().context("flush RyeOS frame")
}

fn write_final(
    stream: &mut lillux::InheritedDuplexChannel,
    request_id: &str,
    body: Value,
) -> Result<()> {
    write_frame(
        stream,
        &Frame {
            protocol: WIRE_PROTOCOL.to_owned(),
            version: WIRE_VERSION,
            kind: FrameKind::Final,
            request_id: Some(request_id.to_owned()),
            body: Some(body),
        },
    )
}

fn write_error(
    stream: &mut lillux::InheritedDuplexChannel,
    request_id: &str,
    message: &str,
) -> Result<()> {
    let bounded = message.chars().take(2_048).collect::<String>();
    write_frame(
        stream,
        &Frame {
            protocol: WIRE_PROTOCOL.to_owned(),
            version: WIRE_VERSION,
            kind: FrameKind::Error,
            request_id: Some(request_id.to_owned()),
            body: Some(json!({"message":bounded})),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt as _;

    fn initialize_result(agent: &str) -> Value {
        json!({"userAgent":agent,"codexHome":"/h","platformFamily":"unix","platformOs":"linux"})
    }

    #[test]
    fn a_workload_at_the_pinned_version_passes_the_version_check() {
        let result = initialize_result("ryeos/0.147.0 (Debian 13.0.0; x86_64) unknown (ryeos; 1)");
        check_server_version("0.147.0", &result).unwrap();
    }

    #[test]
    fn a_workload_at_another_version_is_refused_naming_both_versions() {
        let result = initialize_result("ryeos/0.156.1 (Debian 13.0.0; x86_64) unknown (ryeos; 1)");
        let message = check_server_version("0.147.0", &result)
            .unwrap_err()
            .to_string();
        assert!(message.contains("0.156.1"), "{message}");
        assert!(message.contains("0.147.0"), "{message}");
        assert!(message.contains("re-sign"), "{message}");
        let message = check_server_version("0.147.0", &initialize_result("odd"))
            .unwrap_err()
            .to_string();
        assert!(
            message.contains("did not report a version")
                && message.contains("`odd`")
                && message.contains("0.147.0"),
            "{message}"
        );
    }

    #[test]
    fn only_the_result_notification_event_carries_the_result_marker() {
        let profile: Value = serde_json::from_str(include_str!(
            "../../../../bundles/claude-code/.ryeos/workers/claude-code/lib/hosted/structured-session.profile.json"
        ))
        .unwrap();
        let rules: Vec<NotificationRule> =
            serde_json::from_value(profile["notifications"].clone()).unwrap();
        for rule in rules {
            let event = notification_event(&rule, json!({"turn_id":"t1"}), Vec::new());
            if rule.method == "turn/completed" {
                assert!(rule.result);
                assert_eq!(event["result"], json!(true));
            } else {
                assert!(!rule.result);
                assert!(event.get("result").is_none(), "{}", rule.method);
            }
            assert_eq!(event["payload"], json!({"turn_id":"t1"}));
            assert_eq!(event["event_type"], json!(rule.event_type));
        }
    }

    fn external_request_contract(route_id: &str) -> (RouteRule, HashMap<String, Value>) {
        let profile: Value = serde_json::from_str(include_str!(
            "../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/external-authoring.profile.json"
        ))
        .unwrap();
        let route = serde_json::from_value(
            profile["routes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|route| route["id"] == route_id)
                .unwrap()
                .clone(),
        )
        .unwrap();
        let schemas = [
            (
                "schema/ExternalThreadStartParams.json",
                include_str!("../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/schema/ExternalThreadStartParams.json"),
            ),
            (
                "schema/ExternalThreadResumeParams.json",
                include_str!("../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/schema/ExternalThreadResumeParams.json"),
            ),
            (
                "schema/ExternalTurnStartParams.json",
                include_str!("../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/schema/ExternalTurnStartParams.json"),
            ),
            (
                "schema/ExternalTurnSteerParams.json",
                include_str!("../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/schema/ExternalTurnSteerParams.json"),
            ),
        ]
        .into_iter()
        .map(|(name, bytes)| (name.to_owned(), serde_json::from_str(bytes).unwrap()))
        .collect();
        (route, schemas)
    }

    /// The real stdio route order immediately before call_raw; no process or
    /// upstream request is created by these contract tests.
    fn admit_external_request(
        route_id: &str,
        mut payload: Value,
        bound_thread: Option<&str>,
    ) -> Result<Value> {
        let (route, schemas) = external_request_contract(route_id);
        prepare_session_binding(
            route.session_binding.as_ref(),
            &bound_thread.map(str::to_owned),
            &mut payload,
            true,
        )?;
        // A local startup workspace is not the fixed external environment cwd.
        apply_route_parameters(&route, &mut payload, "/owner/project")?;
        validate_schema_from_map(&schemas, &route.request_schema, &payload)?;
        Ok(payload)
    }

    #[test]
    fn external_request_language_preserves_owner_injection_and_bound_plain_text() {
        for payload in [
            json!({}),
            json!({"experimentalRawEvents":true}),
            json!({"experimentalRawEvents":false,"model":null}),
            json!({"experimentalRawEvents":true,"model":"gpt-5.3-codex"}),
        ] {
            let admitted = admit_external_request("session.start", payload, None).unwrap();
            let (route, _) = external_request_contract("session.start");
            assert_eq!(admitted["environments"], route.fixed_params["environments"]);
            assert_eq!(admitted["cwd"], "/owner/project");
            assert_eq!(admitted["approvalsReviewer"], "user");
        }
        let resumed =
            admit_external_request("session.resume", json!({"threadId":"original"}), None).unwrap();
        assert_eq!(resumed["threadId"], "original");
        assert_eq!(resumed["cwd"], "/owner/project");
        assert_eq!(resumed["approvalsReviewer"], "user");
        for input in [
            json!([{"type":"text","text":"Solve the retained task."}]),
            json!([{"type":"text","text":"first","text_elements":[]},
                   {"type":"text","text":"second"}]),
        ] {
            for (route, mut payload) in [
                ("turn.start", json!({"input":input})),
                (
                    "turn.steer",
                    json!({"input":input,"expectedTurnId":"active-turn"}),
                ),
            ] {
                let admitted =
                    admit_external_request(route, payload.clone(), Some("original")).unwrap();
                assert_eq!(admitted["threadId"], "original");
                assert_eq!(admitted["input"], input);
                payload["threadId"] = json!("original");
                assert!(admit_external_request(route, payload.clone(), Some("original")).is_ok());
                payload["threadId"] = json!("different");
                assert!(admit_external_request(route, payload, Some("original")).is_err());
            }
        }
        assert!(admit_external_request("session.start", json!({}), Some("original")).is_err());
        assert!(admit_external_request("session.resume", json!({}), None).is_err());
        assert!(
            admit_external_request(
                "session.resume",
                json!({"threadId":"original"}),
                Some("original")
            )
            .is_err()
        );
        assert!(admit_external_request("turn.start", json!({"input":[]}), None).is_err());
        assert!(
            admit_external_request(
                "turn.steer",
                json!({"input":[{"type":"text","text":"x"}]}),
                Some("original")
            )
            .is_err()
        );
    }

    #[test]
    fn external_request_language_refuses_unknown_null_and_sticky_overrides() {
        for (route, baseline, bound) in [
            ("session.start", json!({}), None),
            ("session.resume", json!({"threadId":"original"}), None),
            (
                "turn.start",
                json!({"input":[{"type":"text","text":"x"}]}),
                Some("original"),
            ),
            (
                "turn.steer",
                json!({"input":[{"type":"text","text":"x"}],"expectedTurnId":"active"}),
                Some("original"),
            ),
        ] {
            assert!(admit_external_request(route, baseline.clone(), bound).is_ok());
            for field in [
                "config",
                "baseInstructions",
                "developerInstructions",
                "permissions",
                "collaborationMode",
                "environments",
                "runtimeWorkspaceRoots",
                "cwd",
                "approvalPolicy",
                "approvalsReviewer",
                "sandbox",
                "sandboxPolicy",
                "modelProvider",
                "dynamicTools",
                "selectedCapabilityRoots",
                "serviceName",
                "ephemeral",
                "allowProviderModelFallback",
                "historyMode",
                "multiAgentMode",
                "personality",
                "serviceTier",
                "sessionStartSource",
                "threadSource",
                "effort",
                "summary",
                "outputSchema",
                "clientUserMessageId",
                "responsesapiClientMetadata",
                "additionalContext",
                "mockExperimentalField",
                "unknownFutureField",
            ] {
                for value in [Value::Null, json!({"enabled":true})] {
                    let mut payload = baseline.clone();
                    payload[field] = value;
                    assert!(
                        admit_external_request(route, payload, bound).is_err(),
                        "{route}/{field}"
                    );
                }
            }
            if route != "session.start" {
                for field in ["model", "experimentalRawEvents"] {
                    for value in [Value::Null, json!("changed")] {
                        let mut payload = baseline.clone();
                        payload[field] = value;
                        assert!(
                            admit_external_request(route, payload, bound).is_err(),
                            "{route}/{field}"
                        );
                    }
                }
            }
        }
        for model in [
            json!(""),
            json!(" spaced"),
            json!("two models"),
            json!("line\n"),
            json!("é"),
            json!("x".repeat(257)),
            json!({}),
        ] {
            assert!(admit_external_request("session.start", json!({"model":model}), None).is_err());
        }
        assert!(
            admit_external_request("session.start", json!({"model":"x".repeat(256)}), None).is_ok()
        );
        assert!(
            admit_external_request("session.start", json!({"experimentalRawEvents":null}), None)
                .is_err()
        );
    }

    #[test]
    fn external_request_language_refuses_nested_inputs_and_injected_environment_drift() {
        let plain = json!({"type":"text","text":"retained task"});
        let mut refused = vec![Value::Null, json!([]), json!([null]), json!([{}])];
        for field in [
            "path",
            "url",
            "permissions",
            "environments",
            "runtimeWorkspaceRoots",
            "model",
            "unknown",
        ] {
            for value in [Value::Null, json!({"enabled":true})] {
                let mut item = plain.clone();
                item[field] = value;
                refused.push(json!([item]));
            }
        }
        for spans in [
            Value::Null,
            json!([{}]),
            json!([{"byteRange":{"start":0,"end":1},"placeholder":"x"}]),
        ] {
            let mut item = plain.clone();
            item["text_elements"] = spans;
            refused.push(json!([item]));
        }
        for kind in [
            "image",
            "localImage",
            "audio",
            "localAudio",
            "skill",
            "mention",
        ] {
            let mut item = plain.clone();
            item["type"] = json!(kind);
            refused.push(json!([item]));
        }
        for input in refused {
            for (route, payload) in [
                ("turn.start", json!({"input":input})),
                (
                    "turn.steer",
                    json!({"input":input,"expectedTurnId":"active"}),
                ),
            ] {
                assert!(
                    admit_external_request(route, payload, Some("original")).is_err(),
                    "{route}"
                );
            }
        }
        let admitted = admit_external_request("session.start", json!({}), None).unwrap();
        let (route, schemas) = external_request_contract("session.start");
        for (pointer, value) in [
            ("/environments/0/environmentId", json!("local")),
            ("/environments/0/cwd", json!("/controller")),
            ("/environments/0/runtimeWorkspaceRoots", json!(["/"])),
        ] {
            let mut changed = admitted.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(validate_schema_from_map(&schemas, &route.request_schema, &changed).is_err());
        }
        let mut changed = admitted;
        changed["environments"][0]["unknown"] = Value::Null;
        assert!(validate_schema_from_map(&schemas, &route.request_schema, &changed).is_err());
    }

    fn original_configuration_schema_fixtures() -> (HashMap<String, Value>, Value) {
        let schemas = HashMap::from([
            (
                "QNoManagedRequirements.json".to_owned(),
                serde_json::from_str(include_str!(
                    "../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/schema/QNoManagedRequirements.json"
                )).unwrap(),
            ),
            (
                "QOriginalConfigGate.json".to_owned(),
                serde_json::from_str(include_str!(
                    "../../../../bundles/codex/.ryeos/workers/codex/lib/hosted/schema/QOriginalConfigGate.json"
                )).unwrap(),
            ),
        ]);
        let fixtures = serde_json::from_str(include_str!(
            "../../../../bundles/codex/fixtures/external-original-config-responses.json"
        ))
        .unwrap();
        (schemas, fixtures)
    }

    #[test]
    fn original_configuration_responses_follow_the_admitted_schema_validator() {
        let (schemas, fixtures) = original_configuration_schema_fixtures();
        assert_eq!(fixtures["schema"], json!(1));
        let cases = fixtures["cases"].as_array().unwrap();
        assert_eq!(
            cases.len(),
            31,
            "review the complete source-derived fixture inventory"
        );
        let mut ids = HashSet::new();
        let mut accepted = 0;
        for case in cases {
            let id = case["id"].as_str().unwrap();
            assert!(ids.insert(id), "duplicate fixture {id}");
            let schema = case["schema"].as_str().unwrap();
            assert!(
                schemas.contains_key(schema),
                "unadmitted fixture schema {schema}"
            );
            let expected = case["accept"].as_bool().unwrap();
            let result = validate_schema_from_map(&schemas, schema, &case["response"]);
            assert_eq!(result.is_ok(), expected, "fixture {id}: {result:?}");
            accepted += usize::from(expected);
        }
        assert_eq!(accepted, 5);
    }

    #[test]
    fn original_configuration_refusals_do_not_echo_private_mcp_or_endpoint_values() {
        let (schemas, fixtures) = original_configuration_schema_fixtures();
        let baseline = &fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == "pinned_baseline")
            .unwrap()["response"];
        validate_schema_from_map(&schemas, "QOriginalConfigGate.json", baseline).unwrap();
        for (field, value, sensitive_values) in [
            (
                "mcp_servers",
                json!({"private-service": {"url": "https://private-mcp.invalid/hidden-endpoint", "bearer_token": "private-mcp-token-marker"}}),
                vec![
                    "private-service",
                    "https://private-mcp.invalid/hidden-endpoint",
                    "private-mcp-token-marker",
                ],
            ),
            (
                "experimental_thread_config_endpoint",
                json!("https://private-thread-config.invalid/secret-marker"),
                vec!["https://private-thread-config.invalid/secret-marker"],
            ),
        ] {
            let mut response = baseline.clone();
            response["config"][field] = value;
            let error = validate_schema_from_map(&schemas, "QOriginalConfigGate.json", &response)
                .expect_err("unadmitted effect input must refuse");
            let message = format!("{error:#}");
            assert!(message.contains("value failed schema"));
            assert!(message.contains("instance digest"));
            assert!(
                !message.contains(field),
                "refusal exposed raw field {field}"
            );
            for sensitive in sensitive_values {
                assert!(
                    !message.contains(sensitive),
                    "refusal exposed private input"
                );
            }
        }
    }

    #[test]
    fn admitted_profile_file_accepts_new_bound_and_refuses_oversize() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("admitted-profile.json");
        let bytes = vec![b' '; 96 * 1024];
        std::fs::write(&profile, &bytes).unwrap();
        assert_eq!(read_admitted_profile_bytes(&profile).unwrap(), bytes);
        std::fs::write(
            &profile,
            vec![b' '; ryeos_state::objects::MAX_STRUCTURED_SESSION_PROFILE_BYTES + 1],
        )
        .unwrap();
        assert!(read_admitted_profile_bytes(&profile).is_err());
    }

    #[test]
    fn invocation_identity_and_progress_ack_are_exact() {
        let required = BTreeMap::from([
            ("/message/params/tool".to_owned(), json!("execute")),
            ("/message/params/namespace".to_owned(), Value::Null),
        ]);
        for params in [
            json!({"tool":"execute"}),
            json!({"tool":"execute","namespace":null}),
        ] {
            assert!(invocation_identity_matches(
                &required,
                &json!({"message":{"params":params}})
            ));
        }
        for params in [
            json!({"tool":"other"}),
            json!({"tool":"execute","namespace":"other"}),
        ] {
            assert!(!invocation_identity_matches(
                &required,
                &json!({"message":{"params":params}})
            ));
        }
        let mut queue = EventQueue {
            command_progress: Some(CommandProgressBarrier {
                request_id: "command-one".to_owned(),
                digest: "a".repeat(64),
                acknowledged: false,
                deadline: MonotonicDeadline::after(OBSERVATION_ACK_TIMEOUT),
            }),
            ..Default::default()
        };
        assert!(
            queue
                .acknowledge_command_progress("command-two", Some(&"a".repeat(64)))
                .is_err()
        );
        assert!(
            queue
                .acknowledge_command_progress("command-one", Some(&"b".repeat(64)))
                .is_err()
        );
        assert!(!queue.command_progress.as_ref().unwrap().acknowledged);
        queue
            .push(json!({"event_type":"turn.completed","payload":{},"session_observations":[]}))
            .unwrap();
        assert!(queue.take_batch(128, 1, None).unwrap().is_none());
        assert_eq!(queue.events.len(), 1);
        queue
            .acknowledge_command_progress("command-one", Some(&"a".repeat(64)))
            .unwrap();
        assert!(queue.take_batch(128, 1, None).unwrap().is_some());
        assert!(
            queue
                .acknowledge_command_progress("command-one", Some(&"a".repeat(64)))
                .is_err()
        );
    }

    #[test]
    fn oversized_invocation_presentation_is_failure_not_rerun_permission() {
        let template: ValueTemplate = serde_json::from_value(json!({"op":"object","fields":{
            "success":{"op":"pointer","pointer":"/outcome/success"},
            "text":{"op":"json_string","pointer":"/outcome/result","max_bytes":256}
        }}))
        .unwrap();
        let response = render_workload_invocation_result(
            &template,
            ryeos_runtime::workload_client::WorkloadClientOutcome::Failed {
                code: "child-failure".to_owned(),
                message: "x".repeat(1024),
                retryable: false,
            },
        )
        .unwrap();
        assert_eq!(response["success"], false);
        let result: Value = serde_json::from_str(response["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            result,
            json!({"code":"result-unavailable","retryable":false,"execution_may_have_completed":true})
        );
    }

    #[test]
    fn forbidden_fields_reject_presence_including_null() {
        let rule: RouteRule = serde_json::from_value(json!({
            "id":"record.open",
            "method":"record/open",
            "effect_class":"session_mutation",
            "request_schema":"request.json",
            "response_schema":"response.json",
            "fixed_params":{},
            "workspace_fields":[],
            "forbidden_non_null_fields":[],
            "forbidden_fields":["authorityOverride"],
            "response_predicates":[],
            "observations":[],
            "result_retention":"ephemeral",
            "ceremony":null
        }))
        .unwrap();
        for value in [Value::Null, Value::String("disabled".to_owned())] {
            let mut params = json!({"authorityOverride": value});
            assert!(apply_route_parameters(&rule, &mut params, "/workspace").is_err());
        }
    }

    #[test]
    fn item_route_pins_extend_the_route_and_a_caller_cannot_override_them() {
        let mut routes = vec![
            serde_json::from_value::<RouteRule>(json!({
                "id":"session.start",
                "method":"thread/start",
                "effect_class":"session_mutation",
                "request_schema":"request.json",
                "response_schema":"response.json",
                "fixed_params":{"access":"read_write"},
                "workspace_fields":["cwd"],
                "result_retention":"ephemeral"
            }))
            .unwrap(),
        ];
        let pins = ryeos_engine::route_fixed_params::parse_route_fixed_params(
            &json!({"session.start": {"effort": "high"}}),
        )
        .unwrap();
        extend_route_fixed_params(&mut routes, &pins).unwrap();
        let mut admitted = json!({"prompt": "go"});
        apply_route_parameters(&routes[0], &mut admitted, "/workspace").unwrap();
        assert_eq!(admitted["effort"], "high");
        assert_eq!(admitted["access"], "read_write");
        let mut overridden = json!({"effort": "low"});
        assert!(apply_route_parameters(&routes[0], &mut overridden, "/workspace").is_err());
        for colliding in ["access", "cwd"] {
            let pins = ryeos_engine::route_fixed_params::parse_route_fixed_params(
                &json!({"session.start": {colliding: "x"}}),
            )
            .unwrap();
            assert!(extend_route_fixed_params(&mut routes.clone(), &pins).is_err());
        }
        let unknown = ryeos_engine::route_fixed_params::parse_route_fixed_params(
            &json!({"missing.route": {"a": 1}}),
        )
        .unwrap();
        assert!(extend_route_fixed_params(&mut routes, &unknown).is_err());
    }

    #[test]
    fn signed_environment_selection_is_injected_and_cannot_be_overridden() {
        let selection = json!([{
            "environmentId": "ryeos-external-candidate",
            "cwd": "/workspace",
            "runtimeWorkspaceRoots": ["/workspace"]
        }]);
        let rule: RouteRule = serde_json::from_value(json!({
            "id":"session.start",
            "method":"thread/start",
            "effect_class":"session_mutation",
            "request_schema":"request.json",
            "response_schema":"response.json",
            "fixed_params":{"environments":selection},
            "workspace_fields":["cwd"],
            "forbidden_non_null_fields":[],
            "forbidden_fields":[],
            "response_predicates":[],
            "observations":[],
            "result_retention":"ephemeral",
            "ceremony":null
        }))
        .unwrap();
        let mut admitted = json!({});
        apply_route_parameters(&rule, &mut admitted, "/workspace").unwrap();
        assert_eq!(admitted["environments"], selection);
        assert_eq!(admitted["cwd"], "/workspace");
        for caller_value in [Value::Null, json!([]), json!([{"environmentId":"local"}])] {
            let mut overridden = json!({"environments":caller_value});
            assert!(apply_route_parameters(&rule, &mut overridden, "/workspace").is_err());
        }
    }

    fn expired_requests(
        sequences: std::ops::RangeInclusive<u64>,
    ) -> VecDeque<ExpiredServerRequest> {
        sequences
            .map(|event_sequence| ExpiredServerRequest {
                id: format!("approval-{event_sequence}"),
                request_digest: "a".repeat(64),
                event_sequence,
            })
            .collect()
    }

    #[test]
    fn expired_approval_remembered_until_acknowledged() {
        let mut expired = expired_requests(1..=200);
        prune_expired_server_requests(&mut expired, 0).unwrap();
        assert_eq!(expired.len(), 200);
        assert_eq!(expired.front().unwrap().event_sequence, 1);

        // Only acknowledged entries are dropped: with expiries through 100
        // acknowledged, the unacknowledged 101..=200 all stay.
        prune_expired_server_requests(&mut expired, 100).unwrap();
        assert_eq!(expired.len(), 100);
        assert_eq!(expired.front().unwrap().event_sequence, 101);
    }

    #[test]
    fn expired_approval_pruned_after_ack() {
        // No retention cushion: every acknowledged expiry is dropped at once.
        let mut expired = expired_requests(1..=200);
        prune_expired_server_requests(&mut expired, 199).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired.front().unwrap().id, "approval-200");
        prune_expired_server_requests(&mut expired, 200).unwrap();
        assert!(expired.is_empty());
    }

    #[test]
    fn unacknowledged_expired_approvals_beyond_the_backlog_bound_fail_closed() {
        let bound = u64::try_from(MAX_UNACKNOWLEDGED_EXPIRED_SERVER_REQUESTS).unwrap();
        let mut expired = expired_requests(1..=bound);
        prune_expired_server_requests(&mut expired, 0).unwrap();
        expired.push_back(ExpiredServerRequest {
            id: "approval-overflow".to_owned(),
            request_digest: "a".repeat(64),
            event_sequence: bound + 1,
        });
        assert!(prune_expired_server_requests(&mut expired, 0).is_err());
    }

    #[test]
    fn observation_acknowledgement_tracks_pushed_sequences() {
        let mut queue = EventQueue::default();
        for expected in 1..=3 {
            assert_eq!(
                queue
                    .push(json!({"event_type":"delta","payload":{},"session_observations":[]}))
                    .unwrap(),
                expected
            );
        }
        let (_, through, _) = queue.take_batch(128, 1, None).unwrap().unwrap();
        assert_eq!(through, 3);
        assert!(queue.acknowledge_observations(4).is_err());
        queue.acknowledge_observations(through).unwrap();
        assert_eq!(queue.acknowledged_through, 3);
        assert!(queue.acknowledge_observations(2).is_err());
    }

    #[test]
    fn observation_batches_respect_the_exact_serialized_byte_ceiling() {
        let mut queue = EventQueue::default();
        for index in 0..8 {
            queue
                .push(json!({
                    "event_type":"delta",
                    "payload":{"index":index,"text":"x".repeat(64 * 1024)},
                    "session_observations":[]
                }))
                .unwrap();
        }
        let (body, through, _) = queue.take_batch(128, 1, None).unwrap().unwrap();
        assert!(
            serde_json::to_vec(&body).unwrap().len()
                <= ryeos_state::objects::MAX_STRUCTURED_OBSERVATION_BATCH_BYTES
        );
        let count = body["count"].as_u64().unwrap();
        assert!(count > 0 && count < 8);
        assert_eq!(through, count);
        assert_eq!(queue.events.len(), 8 - usize::try_from(count).unwrap());
    }

    #[test]
    fn external_candidate_profile_accepts_the_current_closed_requirement() {
        let mut profile = gating_approval_profile();
        profile.external_candidate = Some(
            ryeos_state::external_execution::admission::ExternalCandidateRequirement {
                schema: 7,
                required_lifecycle_capabilities: Default::default(),
                protocol: ryeos_state::external_execution::admission::PROTOCOL.into(),
                connector_protocol:
                    ryeos_state::external_execution::admission::CONNECTOR_PROTOCOL.into(),
                execution_route: ryeos_state::external_execution::admission::ExternalCandidateExecutionRoute::ConnectorOnly,
                provider_declaration_id: "codex-hosted".into(),
                provider_configuration_destination: "environments.toml".into(),
                runtime_product_declaration_id: "candidate_runtime".into(),
                runtime_authority: ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::CapturedProduct,
                runtime_recipe: ryeos_state::external_execution::admission::ExternalCandidateRuntimeRecipe {
                    schema: 2,
                    runtime_mount_destination: "/runtime".into(),
                    executable_relative_path: "bin/codex".into(),
                    argv0: "codex".into(),
                    arguments: vec!["exec-server".into(), "--listen".into(), "stdio".into()],
                    cwd: "/workspace".into(),
                    environment: std::collections::BTreeMap::new(),
                    max_stdout_bytes: 1024 * 1024,
                    max_stderr_bytes: 1024 * 1024,
                    proc_filesystem: ryeos_state::external_execution::admission::ExternalCandidateProcFilesystem::PidNamespaceNested,
                    contain_process_group: false,
                    nested_sandbox: true,
                },
            },
        );
        validate_structured_session_profile(&profile).unwrap();
    }

    fn gating_approval_profile() -> StructuredSessionProfile {
        serde_json::from_value(json!({
            "schema_version":ryeos_engine::structured_session_profile::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION,
            "transport":"stdio_jsonrpc",
            "http_sse":null,
            "configuration_authority":"immutable_argv",
            "workload_realization_id":"test-realization",
            "workload_executable":"sh",
            "workload_args":[
                "-c",
                "IFS= read -r request; printf '%s\\n' '{\"id\":\"approval-one\",\"method\":\"approval/request\",\"params\":{\"session\":\"session-one\",\"operation\":\"operation-one\",\"command\":\"true\"}}'; IFS= read -r decision; printf '%s\\n' '{\"id\":1,\"result\":{\"ok\":true}}'"
            ],
            "workload_home_env":"TEST_WORKLOAD_HOME",
            "required_process_environment":[],
            "workload_client":null,
            "baseline_config":"baseline.conf",
            "baseline_destination":"config.toml",
            "auxiliary_configs":[],
            "runtime_configs":[],
            "configuration_absence":{"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]},
            "external_candidate":null,
            "portable_state":null,
            "credential_subject":null,
            "initialization":[],
            "recovery":null,
            "route_sets":{"session":["operation.run"]},
            "routes":[{
                "id":"operation.run",
                "method":"operation/run",
                "effect_class":"session_mutation",
                "request_schema":"request.json",
                "response_schema":"response.json",
                "fixed_params":{},
                "workspace_fields":[],
                "forbidden_non_null_fields":[],
                "forbidden_fields":[],
                "response_predicates":[],
                "observations":[],
                "result_retention":"ephemeral",
                "ceremony":null,
                "session_binding":null
            }],
            "notifications":[],
            "ignored_notifications":[],
            "server_requests":[{
                "method":"approval/request",
                "schema":"approval.json",
                "operation_class":"command",
                "correlation":{
                    "upstream_session_pointer":"/message/params/session",
                    "operation_pointer":"/message/params/operation"
                },
                "responses":{
                    "accept":{
                        "reply":{"op":"literal","value":{"decision":"accept"}},
                        "worker_option_label":"accept",
                        "worker_option_scope":"once"
                    },
                    "decline":{
                        "reply":{"op":"literal","value":{"decision":"decline"}},
                        "worker_option_label":"decline",
                        "worker_option_scope":"once"
                    },
                    "expire":{
                        "reply":{"op":"literal","value":{"decision":"decline"}},
                        "worker_option_label":"decline",
                        "worker_option_scope":"once"
                    }
                },
                "deny_only":false,
                "permission_delta_fields":[],
                "required_review_fields":["/message/params/command"],
                "display":{"op":"literal","value":{"command":"true"}}
            }]
        }))
        .unwrap()
    }

    /// The gating fixture's fixed replies. Its templates are literals, so they
    /// evaluate the same against any request.
    fn gating_fixed_replies() -> FixedApprovalReplies {
        let rule = gating_approval_profile().server_requests.remove(0);
        FixedApprovalReplies::at_arrival(&rule, &json!({"message":{}})).unwrap()
    }

    /// The claim a correct decision makes for the gating fixture. Any decision
    /// other than `decline` names the accept entry.
    fn gating_claim(decision: &str) -> ApprovalReplyClaim {
        let replies = gating_fixed_replies();
        let chosen = if decision == "decline" {
            &replies.decline
        } else {
            &replies.accept
        };
        ApprovalReplyClaim {
            option_set_digest: replies.option_set_digest.clone(),
            reply_digest: chosen.reply_digest.clone(),
            worker_option_label: chosen.worker_option_label.clone(),
            worker_option_scope: chosen.worker_option_scope,
            review_digest: None,
        }
    }

    /// An approval control for the gating fixture's one request.
    fn gating_control(
        decision: &str,
        reservation_token: &str,
        claim: &ApprovalReplyClaim,
    ) -> Value {
        json!({
            "kind":"approval_decision",
            "request_id":"approval-one",
            "request_digest":ryeos_state::objects::canonical_value_digest(&json!({
                "id":"approval-one",
                "method":"approval/request",
                "params":{"session":"session-one","operation":"operation-one","command":"true"}
            }))
            .unwrap(),
            "decision":decision,
            "reservation_token":reservation_token,
            "option_set_digest":claim.option_set_digest,
            "reply_digest":claim.reply_digest,
            "worker_option_label":claim.worker_option_label,
            "worker_option_scope":claim.worker_option_scope.as_str(),
        })
    }

    #[test]
    fn protocol_invocation_subprocess_entry() {
        const CHANNEL_ENV: &str = "RYEOS_TEST_INVOCATION_CHANNEL";
        if std::env::var_os(CHANNEL_ENV).is_none() {
            return;
        }
        // SAFETY: the parent test binds and transfers this unique endpoint
        // through Lillux before exec. No borrowed or ambient FD is adopted.
        let channel =
            unsafe { lillux::take_inherited_duplex_channel_from_env(CHANNEL_ENV) }.unwrap();
        let broker = workload_client_broker::start(
            channel,
            &[ryeos_runtime::workload_client::WorkloadClientIngress::StructuredSession],
        )
        .unwrap();
        assert!(broker.endpoint().is_none());
        let root = tempfile::tempdir().unwrap();
        let mut profile = gating_approval_profile();
        let progress_test = std::env::var_os("RYEOS_TEST_INVOCATION_PROGRESS").is_some();
        profile.workload_args = vec!["-c".to_owned(),
            "IFS= read -r request; printf '%s\\n' '{\"id\":\"rpc-one\",\"method\":\"operation/execute\",\"params\":{\"session\":\"session-one\",\"turn\":\"turn-one\",\"call\":\"call-one\",\"name\":\"execute\",\"arguments\":{\"item_ref\":\"tool:fixture/check\",\"ref_bindings\":{},\"params\":{}}}}'; IFS= read -r reply; case \"$reply\" in *'\"success\":false'*) printf '%s\\n' '{\"id\":1,\"result\":{\"ok\":true}}';; *) exit 9;; esac".to_owned()];
        let mapping = serde_json::from_value(json!({
            "registration_route":"session.start","registration_field":"tools",
            "registration":{"op":"literal","value":[]},
            "method":"operation/execute","request_schema":"invoke.json","response_schema":"invoked.json",
            "session_pointer":"/message/params/session","operation_pointer":"/message/params/turn","call_pointer":"/message/params/call",
            "required_values":{"/message/params/name":"execute"},
            "request":{"op":"pointer","pointer":"/message/params/arguments"},
            "response":{"op":"object","fields":{"success":{"op":"pointer","pointer":"/outcome/success"}}}
        })).unwrap();
        profile.workload_client = Some(StructuredSessionWorkloadClient {
            cli_endpoint_env: None,
            structured_session: Some(mapping),
        });
        if progress_test {
            profile.workload_args[1] = profile.workload_args[1].replacen("IFS= read -r request;", r#"IFS= read -r request; printf '%s\n' '{"method":"operation/started","params":{"session":"session-one","turn":"turn-one"}}';"#, 1);
            profile.notifications.push(serde_json::from_value(json!({
                "method":"operation/started","schema":"progress.json","event_type":"operation.started","durable":true,
                "upstream_session_pointer":"/message/params/session",
                "payload":{"op":"literal","value":{}},"ceremony_clear":false,
                "observations":[{"when":[],"value":{"op":"object","fields":{
                    "kind":{"op":"literal","value":"state"},
                    "expected":{"op":"literal","value":"idle"},
                    "next":{"op":"literal","value":"turn_running"},
                    "turn_id":{"op":"pointer","pointer":"/bridge/turn_id"}
                }}}]
            })).unwrap());
        }
        let (_, controls) = sync_channel(1);
        let (results, progress_results) = sync_channel(1);
        let mut lifecycle = BridgeLifecycle::default();
        let mut workload = StructuredWorkload::start(&mut lifecycle, "/bin/sh", root.path().to_str().unwrap(), root.path().to_str().unwrap(),
            profile, "session".to_owned(), HashSet::from([RouteEffectClass::SessionMutation]),
            HashMap::from([("invoke.json".to_owned(),json!({"type":"object"})),
                ("invoked.json".to_owned(),json!({"type":"object","required":["success"],"properties":{"success":{"type":"boolean"}}}))]),
            Arc::new(Mutex::new(EventQueue::default())), controls, results, "/bin/sh", None, &BTreeMap::new(), Vec::new()).unwrap();
        workload.bound_session_id = Some("session-one".to_owned());
        workload.workload_channel = Some(broker.channel());
        let reply = if progress_test {
            workload
                .schemas
                .insert("progress.json".to_owned(), json!({"type":"object"}));
            workload.command_progress = Some("command-one".to_owned());
            workload.active_progress_notifications = vec!["operation/started".to_owned()];
            assert!(
                workload
                    .route(json!({"method":"operation/started",
                "params":{"session":"different-session","turn":"turn-one"}}))
                    .is_err()
            );
            assert!(progress_results.try_recv().is_err());
            assert!(workload.early_command_observations.is_empty());
            // The lifecycle start names the turn the bridge minted when it
            // admitted the turn-starting request.
            workload.held_turn.hold(RunningTurn::mint());
            let key = canonical_id(&json!(1)).unwrap();
            workload.outstanding.insert(key.clone());
            workload
                .send(
                    &json!({"id":1,"method":"operation/run","params":{}}),
                    MonotonicDeadline::after(Duration::from_secs(5)),
                )
                .unwrap();
            workload.receive_one(Duration::from_secs(1)).unwrap();
            let (request_id, progress) = progress_results
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
            let WorkloadCommandOutput::Delta(progress) = progress.unwrap() else {
                panic!("expected progress delta")
            };
            workload.receive_one(Duration::from_secs(1)).unwrap();
            workload.settle_workload_invocations().unwrap();
            assert!(matches!(
                workload.workload_invocations[0].delivery,
                WorkloadInvocationDelivery::AwaitingProgress { .. }
            ));
            {
                let mut events = workload.events.lock().unwrap();
                assert!(events.take_batch(128, 1, None).unwrap().is_none());
                events
                    .acknowledge_command_progress(
                        &request_id,
                        Some(&ryeos_state::objects::canonical_value_digest(&progress).unwrap()),
                    )
                    .unwrap();
            }
            let deadline = MonotonicDeadline::after(Duration::from_secs(5));
            while !workload.responses.contains_key(&key) {
                assert!(!deadline.has_elapsed());
                workload.receive_one(Duration::from_millis(10)).unwrap();
            }
            workload.responses.remove(&key).unwrap()
        } else {
            workload
                .call_raw("operation/run", json!({}), Duration::from_secs(5))
                .unwrap()
        };
        assert_eq!(reply["result"]["ok"], true);
        assert!(workload.workload_invocations.is_empty());
        assert!(
            lifecycle
                .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
                .settled()
        );
    }

    #[test]
    fn in_flight_upstream_call_services_a_gating_workload_invocation() {
        run_gating_invocation(false);
    }

    #[test]
    fn invocation_waits_for_exact_progress_acceptance_before_dispatch() {
        run_gating_invocation(true);
    }

    fn run_gating_invocation(progress: bool) {
        use ryeos_runtime::workload_client::*;
        let (mut channel, child_channel) = lillux::inherited_duplex_channel_pair().unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        if progress {
            command.env("RYEOS_TEST_INVOCATION_PROGRESS", "1");
        }
        command.args([
            "--exact",
            "tests::protocol_invocation_subprocess_entry",
            "--nocapture",
        ]);
        child_channel
            .bind_to_command(&mut command, "RYEOS_TEST_INVOCATION_CHANNEL")
            .unwrap();
        let mut child = command.spawn().unwrap();
        drop(command);
        let deadline = MonotonicDeadline::after(Duration::from_secs(10));
        let mut channel = channel.with_deadline(deadline);
        write_frame(
            &mut channel,
            &WorkloadClientBootFrame {
                protocol: WORKLOAD_CLIENT_PROTOCOL.to_owned(),
                grant_digest: "a".repeat(64),
                ingresses: vec![WorkloadClientIngress::StructuredSession],
                execution_presentation: json!([{}]),
                max_in_flight: 1,
                max_request_bytes: 4096,
                max_lifetime_seconds: 10,
            },
        )
        .unwrap();
        let ready: WorkloadClientReadyFrame = read_frame(&mut channel).unwrap();
        ready.validate().unwrap();
        let request: WorkloadClientDispatchFrame = read_frame(&mut channel).unwrap();
        request.validate().unwrap();
        assert_eq!(
            request.source,
            WorkloadInvocationSource::StructuredSession {
                upstream_session_id: "session-one".to_owned(),
                operation_id: "turn-one".to_owned(),
                call_id: "call-one".to_owned(),
            }
        );
        write_frame(
            &mut channel,
            &WorkloadClientResponseFrame {
                protocol: WORKLOAD_CLIENT_PROTOCOL.to_owned(),
                request_id: request.request.request_id,
                outcome: WorkloadClientOutcome::Failed {
                    code: "test-child-failed".to_owned(),
                    message: "deliberately failed child".to_owned(),
                    retryable: false,
                },
            },
        )
        .unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn gating_approval_schemas() -> HashMap<String, Value> {
        HashMap::from([
            (
                "request.json".to_owned(),
                json!({"type":"object","additionalProperties":false}),
            ),
            (
                "response.json".to_owned(),
                json!({
                    "type":"object",
                    "required":["ok"],
                    "properties":{"ok":{"const":true}},
                    "additionalProperties":false
                }),
            ),
            (
                "approval.json".to_owned(),
                json!({
                    "type":"object",
                    "required":["session","operation","command"],
                    "properties":{
                        "session":{"type":"string"},
                        "operation":{"type":"string"},
                        "command":{"type":"string"}
                    },
                    "additionalProperties":false
                }),
            ),
        ])
    }

    /// Runs the gating-approval fixture and, once its approval is surfaced,
    /// sends one approval control per decision in order. Returns the route
    /// result, each control's outcome in order, and the workload.
    fn run_gating_approval_decisions(
        root: &tempfile::TempDir,
        decisions: &[&str],
    ) -> (Value, Vec<WorkloadCommandResult>, StructuredWorkload) {
        let controls = decisions
            .iter()
            .enumerate()
            .map(|(index, decision)| {
                gating_control(
                    decision,
                    &format!("reservation-{index}"),
                    &gating_claim(decision),
                )
            })
            .collect::<Vec<_>>();
        run_gating_approval_controls(root, controls)
    }

    /// Runs the gating-approval fixture and, once its approval is surfaced,
    /// sends the given approval control bodies in order.
    fn run_gating_approval_controls(
        root: &tempfile::TempDir,
        bodies: Vec<Value>,
    ) -> (Value, Vec<WorkloadCommandResult>, StructuredWorkload) {
        let workload_home = root.path().join("home");
        std::fs::create_dir(&workload_home).unwrap();
        let events = Arc::new(Mutex::new(EventQueue::default()));
        let (control_sender, controls) = sync_channel(1);
        let (result_sender, results) = sync_channel(bodies.len());
        let observed_events = Arc::clone(&events);
        let control_count = bodies.len();
        let controller = std::thread::spawn(move || {
            let deadline = MonotonicDeadline::after(Duration::from_secs(2));
            while !observed_events
                .lock()
                .unwrap()
                .events
                .iter()
                .any(|event| event["event_type"] == "approval.requested")
            {
                assert!(!deadline.has_elapsed(), "approval event was not surfaced");
                lillux::time::sleep(Duration::from_millis(1));
            }
            for (index, body) in bodies.into_iter().enumerate() {
                control_sender
                    .send(PendingControl {
                        request_id: format!("control-{index}"),
                        body,
                    })
                    .unwrap();
            }
        });
        let mut lifecycle = BridgeLifecycle::default();
        let mut workload = StructuredWorkload::start(
            &mut lifecycle,
            "/bin/sh",
            root.path().to_str().unwrap(),
            workload_home.to_str().unwrap(),
            gating_approval_profile(),
            "session".to_owned(),
            HashSet::from([RouteEffectClass::SessionMutation]),
            gating_approval_schemas(),
            events,
            controls,
            result_sender,
            "/bin/sh",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        workload.bound_session_id = Some("session-one".to_owned());
        let result = workload
            .handle(
                json!({"route_id":"operation.run","payload":{}}),
                root.path().to_str().unwrap(),
            )
            .unwrap();
        controller.join().unwrap();
        let outcomes = (0..control_count)
            .map(|_| results.recv_timeout(Duration::from_secs(1)).unwrap())
            .collect();
        (result, outcomes, workload)
    }

    #[test]
    fn approval_cancel_decision_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (result, outcomes, mut workload) =
            run_gating_approval_decisions(&root, &["cancel", "accept"]);
        assert_eq!(result["response"]["result"], json!({"ok":true}));
        let [(cancel_id, cancel), (accept_id, accept)] = <[_; 2]>::try_from(outcomes).unwrap();
        assert_eq!(cancel_id, "control-0");
        assert_eq!(
            cancel.unwrap_err(),
            "approval decision `cancel` is not a RyeOS-recorded decision"
        );
        // The refused decision left the request pending: the later accept
        // still found and resolved it.
        assert_eq!(accept_id, "control-1");
        let WorkloadCommandOutput::Final(accepted) = accept.unwrap() else {
            panic!("expected final control result")
        };
        assert_eq!(accepted, json!({"resolved":true}));

        // The vocabulary is checked before the pending lookup and the refusal
        // is typed.
        let refused = workload
            .handle_approval(
                json!({"operation":"approval","requestId":"approval-absent","decision":"cancel"})
                    .as_object()
                    .unwrap(),
                &"d".repeat(64),
                &gating_claim("cancel"),
            )
            .unwrap_err();
        assert!(matches!(
            refused.downcast_ref::<RefusalClass>(),
            Some(RefusalClass::UnrecordedApprovalDecision)
        ));
        assert!(
            refused
                .to_string()
                .contains("approval decision `cancel` is not a RyeOS-recorded decision")
        );
    }

    #[test]
    fn retired_profile_schema_is_refused_before_decode() {
        use ryeos_engine::structured_session_profile::StructuredSessionProfileSchemaRefusal;
        let mut profile = json!({"schema_version":11,"server_requests":[{
            "responses":{"cancel":{"op":"literal","value":null}}
        }]});
        let refusal = require_current_profile_schema(&profile).unwrap_err();
        assert_eq!(
            refusal.downcast_ref::<StructuredSessionProfileSchemaRefusal>(),
            Some(&StructuredSessionProfileSchemaRefusal { found: Some(11) })
        );
        assert!(refusal.to_string().contains("Cure: migrate the profile"));
        profile["schema_version"] = json!(
            ryeos_engine::structured_session_profile::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION
        );
        require_current_profile_schema(&profile).unwrap();
    }

    #[test]
    fn approval_accept_and_decline_still_deliver() {
        for decision in ["accept", "decline"] {
            let root = tempfile::tempdir().unwrap();
            let (result, outcomes, _workload) = run_gating_approval_decisions(&root, &[decision]);
            assert_eq!(result["response"]["result"], json!({"ok":true}));
            let [(control_id, outcome)] = <[_; 1]>::try_from(outcomes).unwrap();
            assert_eq!(control_id, "control-0");
            let WorkloadCommandOutput::Final(resolved) = outcome.unwrap() else {
                panic!("expected final control result")
            };
            assert_eq!(resolved, json!({"resolved":true}), "decision {decision}");
        }
    }

    #[test]
    fn approval_replies_are_fixed_and_digested_at_arrival() {
        let root = tempfile::tempdir().unwrap();
        let (_, outcomes, workload) = run_gating_approval_decisions(&root, &["accept"]);
        let [(_, outcome)] = <[_; 1]>::try_from(outcomes).unwrap();
        outcome.unwrap();
        let requested = workload
            .events
            .lock()
            .unwrap()
            .events
            .iter()
            .find(|event| event["event_type"] == "approval.requested")
            .cloned()
            .expect("the approval request was surfaced");
        let payload = &requested["payload"];
        let digest = |value: Value| ryeos_state::objects::canonical_value_digest(&value).unwrap();
        let replies = json!({
            "accept":{
                "reply_digest":digest(json!({"decision":"accept"})),
                "worker_option_label":"accept",
                "worker_option_scope":"once",
            },
            "decline":{
                "reply_digest":digest(json!({"decision":"decline"})),
                "worker_option_label":"decline",
                "worker_option_scope":"once",
            },
            "expire":{
                "reply_digest":digest(json!({"decision":"decline"})),
                "worker_option_label":"decline",
                "worker_option_scope":"once",
            },
        });
        assert_eq!(payload["replies"], replies);
        assert_eq!(payload["option_set_digest"], digest(replies.clone()));
        assert_eq!(
            payload["option_set_digest"],
            gating_fixed_replies().option_set_digest
        );
        // Only digests and labels leave the bridge, never a reply value.
        assert!(payload["replies"]["accept"].get("reply").is_none());
    }

    #[test]
    fn a_reply_that_differs_from_its_recorded_digest_is_refused_and_not_sent() {
        let root = tempfile::tempdir().unwrap();
        let accept = gating_claim("accept");
        let decline = gating_claim("decline");
        let wrong_reply = ApprovalReplyClaim {
            reply_digest: decline.reply_digest.clone(),
            ..accept.clone()
        };
        let wrong_option_set = ApprovalReplyClaim {
            option_set_digest: "e".repeat(64),
            ..accept.clone()
        };
        let wrong_label = ApprovalReplyClaim {
            worker_option_label: "acceptForSession".to_owned(),
            ..accept.clone()
        };
        let wrong_scope = ApprovalReplyClaim {
            worker_option_scope: WorkerOptionScope::Turn,
            ..accept.clone()
        };
        let (result, outcomes, mut workload) = run_gating_approval_controls(
            &root,
            vec![
                gating_control("accept", "reservation-0", &wrong_reply),
                gating_control("accept", "reservation-1", &wrong_option_set),
                gating_control("accept", "reservation-2", &wrong_label),
                gating_control("accept", "reservation-3", &wrong_scope),
                gating_control("accept", "reservation-4", &accept),
            ],
        );
        assert_eq!(result["response"]["result"], json!({"ok":true}));
        let [refused @ .., (accepted_id, accepted)] = <[_; 5]>::try_from(outcomes).unwrap();
        for (_, refusal) in refused {
            assert_eq!(
                refusal.unwrap_err(),
                "approval decision does not name the reply recorded when the request arrived"
            );
        }
        // Nothing was sent and the request stayed pending: the one correct
        // decision still found it and was the only reply delivered.
        assert_eq!(accepted_id, "control-4");
        let WorkloadCommandOutput::Final(accepted) = accepted.unwrap() else {
            panic!("expected final control result")
        };
        assert_eq!(accepted, json!({"resolved":true}));

        // A reply whose template no longer yields the recorded digest is
        // refused, typed, even when the decision names the recorded digest.
        let key = canonical_id(&json!("approval-drifted")).unwrap();
        let message = json!({
            "id":"approval-drifted",
            "method":"approval/request",
            "params":{"session":"session-one","operation":"operation-one","command":"true"}
        });
        let request_digest = ryeos_state::objects::canonical_value_digest(&message).unwrap();
        let mut drifted = gating_fixed_replies();
        drifted.accept.reply = json!({"decision":"acceptForSession"});
        drifted.accept.reply_digest =
            ryeos_state::objects::canonical_value_digest(&drifted.accept.reply).unwrap();
        let claim = ApprovalReplyClaim {
            option_set_digest: drifted.option_set_digest.clone(),
            reply_digest: drifted.accept.reply_digest.clone(),
            worker_option_label: drifted.accept.worker_option_label.clone(),
            worker_option_scope: drifted.accept.worker_option_scope,
            review_digest: None,
        };
        workload.server_requests.insert(
            key.clone(),
            PendingServerRequest {
                message,
                bridge: idle_bridge_root(),
                request_digest: request_digest.clone(),
                replies: drifted,
                expires_at: MonotonicDeadline::after(APPROVAL_TTL),
            },
        );
        let refusal = workload
            .handle_approval(
                json!({"operation":"approval","requestId":"approval-drifted","decision":"accept"})
                    .as_object()
                    .unwrap(),
                &request_digest,
                &claim,
            )
            .unwrap_err();
        assert!(matches!(
            refusal.downcast_ref::<RefusalClass>(),
            Some(RefusalClass::ApprovalReplyDigestMismatch)
        ));
        assert_eq!(
            RefusalClass::ApprovalReplyDigestMismatch.code(),
            "approval_reply_digest_mismatch"
        );
        assert!(workload.server_requests.contains_key(&key));
    }

    #[test]
    fn a_reply_template_that_fails_at_arrival_refuses_the_request() {
        let root = tempfile::tempdir().unwrap();
        let mut profile = gating_approval_profile();
        profile.workload_args = vec![
            "-c".to_owned(),
            "printf '%s\\n' '{\"ready\":true}'; IFS= read -r value".to_owned(),
        ];
        profile.server_requests[0].responses.accept.reply = ValueTemplate::Pointer {
            pointer: "/message/params/absent".to_owned(),
            optional: false,
            max_string_bytes: default_template_string_limit(),
        };
        let (_, controls) = sync_channel(1);
        let (results, _) = sync_channel(1);
        let events = Arc::new(Mutex::new(EventQueue::default()));
        let mut lifecycle = BridgeLifecycle::default();
        let mut workload = StructuredWorkload::start(
            &mut lifecycle,
            "/bin/sh",
            root.path().to_str().unwrap(),
            root.path().to_str().unwrap(),
            profile,
            "session".to_owned(),
            HashSet::new(),
            gating_approval_schemas(),
            Arc::clone(&events),
            controls,
            results,
            "/bin/sh",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        workload.bound_session_id = Some("session-one".to_owned());
        let error = workload
            .route(json!({
                "id":"approval-one",
                "method":"approval/request",
                "params":{"session":"session-one","operation":"operation-one","command":"true"}
            }))
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<RefusalClass>(),
            Some(RefusalClass::ApprovalReplyUnevaluableAtArrival)
        ));
        assert!(workload.server_requests.is_empty());
        let (batch, _, _) = events
            .lock()
            .unwrap()
            .take_batch(128, 1, None)
            .unwrap()
            .expect("refusal must be queued for the daemon");
        let events = batch["events"].as_array().unwrap();
        assert!(
            events
                .iter()
                .all(|event| event["event_type"] != "approval.requested")
        );
        let refused = events
            .iter()
            .find(|event| event["event_type"] == "bridge.refused")
            .expect("the refusal is reported");
        assert_eq!(
            refused["payload"]["class"],
            "approval_reply_unevaluable_at_arrival"
        );
        assert!(
            lifecycle
                .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
                .settled()
        );
    }

    #[test]
    fn a_profile_response_with_a_non_once_scope_is_refused() {
        // The gating rule is not deny-only and declares no grant pointers, so
        // it may not declare an option that reaches the turn.
        let mut turn = gating_approval_profile();
        turn.server_requests[0]
            .responses
            .decline
            .worker_option_scope = WorkerOptionScope::Turn;
        let refusal = validate_structured_session_profile(&turn).unwrap_err();
        assert!(refusal.to_string().contains("deny-only"), "{refusal:#}");

        validate_structured_session_profile(&gating_approval_profile()).unwrap();
        for label in [
            String::new(),
            "x".repeat(MAX_WORKER_OPTION_LABEL_BYTES + 1),
            "accept\nnow".to_owned(),
        ] {
            let mut profile = gating_approval_profile();
            profile.server_requests[0]
                .responses
                .expire
                .worker_option_label = label.clone();
            assert!(
                validate_structured_session_profile(&profile).is_err(),
                "label {label:?} was admitted"
            );
        }
    }

    #[test]
    fn session_or_always_scope_is_refused() {
        let response = |scope: &str| {
            json!({
                "reply":{"op":"literal","value":{"decision":"accept"}},
                "worker_option_label":"accept",
                "worker_option_scope":scope,
            })
        };
        for (scope, admitted) in [
            ("once", WorkerOptionScope::Once),
            ("turn", WorkerOptionScope::Turn),
        ] {
            assert_eq!(
                serde_json::from_value::<ApprovalResponse>(response(scope))
                    .unwrap()
                    .worker_option_scope,
                admitted
            );
        }
        for scope in [
            "always",
            "session",
            "for_session",
            "acceptForSession",
            "Once",
            "",
        ] {
            assert!(
                serde_json::from_value::<ApprovalResponse>(response(scope)).is_err(),
                "scope {scope:?} was admitted"
            );
        }
        let mut missing = response("once");
        missing
            .as_object_mut()
            .unwrap()
            .remove("worker_option_scope");
        assert!(serde_json::from_value::<ApprovalResponse>(missing).is_err());
    }

    /// A rule shaped like a worker's permission request whose three replies
    /// are one literal granting nothing, every option reaching the turn.
    fn turn_scope_rule() -> ServerRequestRule {
        let mut rule = gating_approval_profile().server_requests.remove(0);
        rule.deny_only = true;
        rule.grant_pointers = vec!["/permissions".to_owned()];
        let reply = json!({
            "permissions":{"fileSystem":null,"network":null,"paths":[],"note":""},
            "scope":"turn",
        });
        for response in [
            &mut rule.responses.accept,
            &mut rule.responses.decline,
            &mut rule.responses.expire,
        ] {
            response.reply = ValueTemplate::Literal {
                value: reply.clone(),
            };
            response.worker_option_label = "turn".to_owned();
            response.worker_option_scope = WorkerOptionScope::Turn;
        }
        rule
    }

    #[test]
    fn turn_scope_is_admitted_only_where_no_reply_can_grant() {
        validate_turn_scope(&turn_scope_rule()).unwrap();
        let mut profile = gating_approval_profile();
        profile.server_requests = vec![turn_scope_rule()];
        validate_structured_session_profile(&profile).unwrap();

        // A grant pointer absent from every reply grants nothing either.
        let mut absent = turn_scope_rule();
        absent.grant_pointers.push("/grant".to_owned());
        validate_turn_scope(&absent).unwrap();

        let mut not_deny_only = turn_scope_rule();
        not_deny_only.deny_only = false;
        let mut no_pointers = turn_scope_rule();
        no_pointers.grant_pointers.clear();
        let mut not_literal = turn_scope_rule();
        not_literal.responses.expire.reply = ValueTemplate::Pointer {
            pointer: "/message/params".to_owned(),
            optional: false,
            max_string_bytes: default_template_string_limit(),
        };
        let mut grants = turn_scope_rule();
        grants.responses.accept.reply = ValueTemplate::Literal {
            value: json!({"permissions":{"fileSystem":{"write":["/"]},"network":null}}),
        };
        let mut grants_true = turn_scope_rule();
        grants_true.responses.decline.reply = ValueTemplate::Literal {
            value: json!({"permissions":{"network":{"enabled":true}}}),
        };
        let mut relative_pointer = turn_scope_rule();
        relative_pointer.grant_pointers = vec!["permissions".to_owned()];
        for (case, rule) in [
            ("not deny-only", not_deny_only),
            ("no grant pointers", no_pointers),
            ("non-literal reply", not_literal),
            ("a reply that grants", grants),
            ("a reply that grants a flag", grants_true),
            ("a pointer that is not a JSON pointer", relative_pointer),
        ] {
            assert!(validate_turn_scope(&rule).is_err(), "{case} was admitted");
            let mut profile = gating_approval_profile();
            profile.server_requests = vec![rule];
            assert!(
                validate_structured_session_profile(&profile).is_err(),
                "{case} was admitted by the profile loader"
            );
        }

        // A rule whose options all answer once needs none of this.
        let mut once = turn_scope_rule();
        for response in [
            &mut once.responses.accept,
            &mut once.responses.decline,
            &mut once.responses.expire,
        ] {
            response.worker_option_scope = WorkerOptionScope::Once;
        }
        once.deny_only = false;
        once.grant_pointers.clear();
        validate_turn_scope(&once).unwrap();
    }

    fn patch_notification(durable: bool) -> NotificationRule {
        serde_json::from_value(json!({
            "method":"item/patch",
            "schema":"patch.json",
            "upstream_session_pointer":null,
            "event_type":"item.patch_updated",
            "durable":durable,
            "payload":{"op":"literal","value":{}},
        }))
        .unwrap()
    }

    fn patch_review() -> ReviewContent {
        ReviewContent {
            event_type: "item.patch_updated".to_owned(),
            item_pointer: "/message/params/itemId".to_owned(),
            event_item_pointer: "/item_id".to_owned(),
            content_pointer: "/changes".to_owned(),
        }
    }

    /// A rule may name where its reviewable content is delivered only as a
    /// durable event its own profile emits, through bounded JSON pointers.
    #[test]
    fn review_content_is_admitted_only_for_a_durable_event_of_the_profile() {
        validate_review_content(&patch_review(), &[patch_notification(true)]).unwrap();
        assert!(validate_review_content(&patch_review(), &[patch_notification(false)]).is_err());
        assert!(validate_review_content(&patch_review(), &[]).is_err());
        let mut relative = patch_review();
        relative.content_pointer = "changes".to_owned();
        assert!(validate_review_content(&relative, &[patch_notification(true)]).is_err());
        let mut long = patch_review();
        long.item_pointer = format!("/{}", "x".repeat(512));
        assert!(validate_review_content(&long, &[patch_notification(true)]).is_err());

        // The profile loader applies it: a rule reviewing an event type no
        // notification of the profile emits is refused.
        let mut profile = gating_approval_profile();
        profile.server_requests[0].review_content = Some(patch_review());
        assert!(validate_structured_session_profile(&profile).is_err());

        // The declaration is part of the rule's wire shape, closed to unknown
        // fields.
        let mut rule = json!({
            "event_type":"item.patch_updated",
            "item_pointer":"/message/params/itemId",
            "event_item_pointer":"/item_id",
            "content_pointer":"/changes",
        });
        serde_json::from_value::<ReviewContent>(rule.clone()).unwrap();
        rule["extra"] = json!(true);
        assert!(serde_json::from_value::<ReviewContent>(rule).is_err());
    }

    /// A bounded value is delivered whole while it fits and as null when it
    /// does not, so an oversized content is not delivered rather than ending
    /// the session.
    #[test]
    fn a_bounded_value_is_null_when_it_does_not_fit() {
        let template: ValueTemplate = serde_json::from_value(
            json!({"op":"bounded","pointer":"/message/changes","max_bytes":32}),
        )
        .unwrap();
        let small = json!({"message":{"changes":[{"diff":"+a"}]}});
        assert_eq!(
            evaluate_template(&template, &small).unwrap(),
            json!([{"diff":"+a"}])
        );
        let large = json!({"message":{"changes":[{"diff":"+".repeat(64)}]}});
        assert_eq!(evaluate_template(&template, &large).unwrap(), Value::Null);
        assert!(evaluate_template(&template, &json!({"message":{}})).is_err());
    }

    /// A rule whose options answer once may drop deny-only, but one that
    /// offers a `turn` option may not, whatever else it declares.
    #[test]
    fn turn_scope_is_refused_on_a_rule_that_is_not_deny_only() {
        let mut rule = turn_scope_rule();
        rule.deny_only = false;
        let error = validate_turn_scope(&rule).unwrap_err();
        assert!(format!("{error:#}").contains("deny-only"), "{error:#}");
        let mut profile = gating_approval_profile();
        profile.server_requests = vec![rule.clone()];
        assert!(validate_structured_session_profile(&profile).is_err());
        // One `turn` option among `once` options is enough to refuse it.
        rule.responses.accept.worker_option_scope = WorkerOptionScope::Once;
        rule.responses.expire.worker_option_scope = WorkerOptionScope::Once;
        assert!(validate_turn_scope(&rule).is_err());
    }

    /// Every shipped rule a person can accept names the permission deltas
    /// that make a request unacceptable, and either the fields a person
    /// reviews in the request or where its reviewable content is delivered,
    /// so accept is only ever possible for a reviewable request that widens
    /// nothing.
    #[test]
    fn every_shipped_acceptable_rule_names_its_deltas_and_review_fields() {
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut acceptable = 0usize;
        for bundle in std::fs::read_dir(&bundles).unwrap() {
            let workers = bundle.unwrap().path().join(".ryeos/workers");
            let Ok(workers) = std::fs::read_dir(&workers) else {
                continue;
            };
            for worker in workers {
                let hosted = worker.unwrap().path().join("lib/hosted");
                let Ok(profiles) = std::fs::read_dir(&hosted) else {
                    continue;
                };
                for profile in profiles {
                    let path = profile.unwrap().path();
                    if !path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".profile.json"))
                    {
                        continue;
                    }
                    let document: Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    let Some(requests) = document["server_requests"].as_array() else {
                        continue;
                    };
                    for request in requests {
                        let rule: ServerRequestRule = serde_json::from_value(request.clone())
                            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                        if rule.deny_only {
                            continue;
                        }
                        assert!(
                            !rule.permission_delta_fields.is_empty()
                                && (!rule.required_review_fields.is_empty()
                                    || rule.review_content.is_some()),
                            "{}: `{}` is acceptable but names no permission delta or no \
                             reviewable field",
                            path.display(),
                            rule.method
                        );
                        acceptable += 1;
                    }
                }
            }
        }
        // Three shipped Codex profiles carry two acceptable rules each.
        assert!(
            acceptable >= 6,
            "only {acceptable} acceptable rules checked"
        );
    }

    #[test]
    fn every_shipped_approval_response_names_a_worker_label_and_an_admitted_scope() {
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut checked = 0usize;
        for bundle in std::fs::read_dir(&bundles).unwrap() {
            let workers = bundle.unwrap().path().join(".ryeos/workers");
            let Ok(workers) = std::fs::read_dir(&workers) else {
                continue;
            };
            for worker in workers {
                let hosted = worker.unwrap().path().join("lib/hosted");
                let Ok(profiles) = std::fs::read_dir(&hosted) else {
                    continue;
                };
                for profile in profiles {
                    let path = profile.unwrap().path();
                    if !path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".profile.json"))
                    {
                        continue;
                    }
                    let document: Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    for request in document["server_requests"].as_array().unwrap() {
                        let rule: ServerRequestRule = serde_json::from_value(request.clone())
                            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                        // Scope is `once` or `turn` by type; `turn` only where
                        // no reply of the rule can grant anything.
                        validate_turn_scope(&rule)
                            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                        let responses = &rule.responses;
                        for response in [&responses.accept, &responses.decline, &responses.expire] {
                            validate_worker_option_label(&response.worker_option_label)
                                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                            assert!(
                                matches!(
                                    response.worker_option_scope,
                                    WorkerOptionScope::Once | WorkerOptionScope::Turn
                                ),
                                "{}",
                                path.display()
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
        // The shipped Codex and OpenCode profiles carry approval rules.
        assert!(
            checked >= 3 * 10,
            "only {checked} shipped responses checked"
        );
    }

    #[test]
    fn in_flight_upstream_call_services_a_gating_approval() {
        let root = tempfile::tempdir().unwrap();
        let workload_home = root.path().join("home");
        std::fs::create_dir(&workload_home).unwrap();
        let profile = gating_approval_profile();
        let schemas = HashMap::from([
            (
                "request.json".to_owned(),
                json!({"type":"object","additionalProperties":false}),
            ),
            (
                "response.json".to_owned(),
                json!({
                    "type":"object",
                    "required":["ok"],
                    "properties":{"ok":{"const":true}},
                    "additionalProperties":false
                }),
            ),
            (
                "approval.json".to_owned(),
                json!({
                    "type":"object",
                    "required":["session","operation","command"],
                    "properties":{
                        "session":{"type":"string"},
                        "operation":{"type":"string"},
                        "command":{"type":"string"}
                    },
                    "additionalProperties":false
                }),
            ),
        ]);
        let events = Arc::new(Mutex::new(EventQueue::default()));
        let (control_sender, controls) = sync_channel(1);
        let (result_sender, results) = sync_channel(1);
        let observed_events = Arc::clone(&events);
        let controller = std::thread::spawn(move || {
            let deadline = MonotonicDeadline::after(Duration::from_secs(2));
            loop {
                if observed_events
                    .lock()
                    .unwrap()
                    .events
                    .iter()
                    .any(|event| event["event_type"] == "approval.requested")
                {
                    control_sender
                        .send(PendingControl {
                            request_id: "control-one".to_owned(),
                            body: gating_control(
                                "accept",
                                "reservation-one",
                                &gating_claim("accept"),
                            ),
                        })
                        .unwrap();
                    return;
                }
                assert!(!deadline.has_elapsed(), "approval event was not surfaced");
                lillux::time::sleep(Duration::from_millis(1));
            }
        });
        let mut lifecycle = BridgeLifecycle::default();
        let mut workload = StructuredWorkload::start(
            &mut lifecycle,
            "/bin/sh",
            root.path().to_str().unwrap(),
            workload_home.to_str().unwrap(),
            profile,
            "session".to_owned(),
            HashSet::from([RouteEffectClass::SessionMutation]),
            schemas,
            events,
            controls,
            result_sender,
            "/bin/sh",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        workload.bound_session_id = Some("session-one".to_owned());

        let result = workload
            .handle(
                json!({"route_id":"operation.run","payload":{}}),
                root.path().to_str().unwrap(),
            )
            .unwrap();

        controller.join().unwrap();
        assert_eq!(result["response"]["result"], json!({"ok":true}));
        let (control_id, control_result) = results.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(control_id, "control-one");
        let WorkloadCommandOutput::Final(control_result) = control_result.unwrap() else {
            panic!("expected final control result")
        };
        assert_eq!(control_result, json!({"resolved":true}));

        let sentinel = "DEVICE-CREDENTIAL-SENTINEL";
        let schema_error = workload
            .validate_schema("response.json", &json!({"ok":sentinel}))
            .unwrap_err()
            .to_string();
        assert!(!schema_error.contains(sentinel));
        assert!(schema_error.contains("instance digest"));

        // More expiries than the old 128-entry ring, none of them acknowledged
        // yet: the first is still remembered as expired.
        let expired_digest = "a".repeat(64);
        let mut expiry_sequences = Vec::new();
        for index in 0..200 {
            let event_sequence = workload
                .push_sequenced_event(json!({"event_type":"approval.expired","payload":{}}))
                .unwrap();
            expiry_sequences.push(event_sequence);
            workload
                .expired_server_requests
                .push_back(ExpiredServerRequest {
                    id: canonical_id(&json!(format!("approval-expired-{index}"))).unwrap(),
                    request_digest: expired_digest.clone(),
                    event_sequence,
                });
            let acknowledged_through = workload.events.lock().unwrap().acknowledged_through;
            prune_expired_server_requests(
                &mut workload.expired_server_requests,
                acknowledged_through,
            )
            .unwrap();
        }
        assert_eq!(workload.expired_server_requests.len(), 200);
        let late_decision = |index: usize| {
            json!({
                "operation":"approval",
                "requestId":format!("approval-expired-{index}"),
                "decision":"decline",
            })
        };
        let expired = workload
            .handle_approval(
                late_decision(0).as_object().unwrap(),
                &expired_digest,
                &gating_claim("decline"),
            )
            .unwrap();
        assert_eq!(
            expired,
            json!({
                "resolved":false,
                "outcome":"expired",
                "request_id":"approval-expired-0",
                "request_digest":expired_digest,
            })
        );
        // As soon as RyeOS acknowledges an expiry event, that entry is
        // forgotten: a late decision for it gets the typed `absent` answer,
        // while expiries not yet acknowledged still answer `expired`.
        workload
            .events
            .lock()
            .unwrap()
            .acknowledge_observations(expiry_sequences[99])
            .unwrap();
        assert_eq!(
            workload
                .handle_approval(
                    late_decision(0).as_object().unwrap(),
                    &expired_digest,
                    &gating_claim("decline"),
                )
                .unwrap(),
            json!({
                "resolved":false,
                "outcome":"absent",
                "request_id":"approval-expired-0",
                "request_digest":expired_digest,
            })
        );
        assert_eq!(workload.expired_server_requests.len(), 100);
        assert_eq!(
            workload
                .handle_approval(
                    late_decision(100).as_object().unwrap(),
                    &expired_digest,
                    &gating_claim("decline"),
                )
                .unwrap()["outcome"],
            "expired"
        );
        let pushed_through = workload.events.lock().unwrap().pushed_through;
        workload
            .events
            .lock()
            .unwrap()
            .acknowledge_observations(pushed_through)
            .unwrap();
        assert_eq!(
            workload
                .handle_approval(
                    late_decision(199).as_object().unwrap(),
                    &expired_digest,
                    &gating_claim("decline"),
                )
                .unwrap()["outcome"],
            "absent"
        );
        assert!(workload.expired_server_requests.is_empty());

        let reused_key = canonical_id(&json!("approval-reused")).unwrap();
        let old_digest = "b".repeat(64);
        let new_digest = "c".repeat(64);
        workload.server_requests.insert(
            reused_key.clone(),
            PendingServerRequest {
                message: json!({
                    "id":"approval-reused",
                    "method":"approval/request",
                    "params":{"session":"session-one","operation":"operation-new","command":"false"}
                }),
                bridge: idle_bridge_root(),
                request_digest: new_digest,
                replies: gating_fixed_replies(),
                expires_at: MonotonicDeadline::after(APPROVAL_TTL),
            },
        );
        let late_old_decision = json!({
            "operation":"approval",
            "requestId":"approval-reused",
            "decision":"decline",
        });
        assert!(
            workload
                .handle_approval(
                    late_old_decision.as_object().unwrap(),
                    &old_digest,
                    &gating_claim("decline"),
                )
                .is_err()
        );
        assert!(workload.server_requests.contains_key(&reused_key));
    }

    const HTTP_FIXTURE_SERVER: &str = r#"
import base64, json, os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Exercise startup backpressure before publishing the listener. This must not
# wait for HTTP readiness to begin draining, and no diagnostic bytes are public.
import sys
sys.stderr.buffer.write(b"private-startup-diagnostic\n" * 100000)
sys.stderr.buffer.flush()

expected = "Basic " + base64.b64encode(
    ("%s:%s" % (os.environ["FX_HTTP_USER"], os.environ["FX_HTTP_PASSWORD"])).encode()
).decode()

for xdg in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
    if not os.environ.get(xdg, "").strip():
        raise SystemExit("workload XDG home was not supplied: " + xdg)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def authorized(self):
        if self.headers.get("Authorization") != expected:
            self.send_error(401)
            return False
        return True

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self.authorized():
            return
        if self.path == "/session":
            self.reply(200, {"session_id": "ses_fixture"})
        else:
            self.send_error(404)

    def do_GET(self):
        if not self.authorized():
            return
        if self.path == "/event":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(
                b'data: {"id":"evt_1","type":"session.created","properties":{"sessionID":"ses_fixture"}}\n\n'
            )
            self.wfile.flush()
            threading.Event().wait(300)
        elif self.path == "/health":
            self.reply(200, {"ok": True})
        elif self.path.startswith("/session/"):
            self.reply(200, {"ok": True, "path": self.path})
        else:
            self.send_error(404)

server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
print("listening on http://127.0.0.1:%d" % server.server_port, flush=True)
server.serve_forever()
"#;

    fn http_sse_profile() -> StructuredSessionProfile {
        let http_sse = json!({
            "username_env":"FX_HTTP_USER","password_env":"FX_HTTP_PASSWORD",
            "listener_stdout_prefix":"listening on http://127.0.0.1:",
            "readiness_path":"/health","readiness_schema":"health.json",
            "event_path":"/event","event_type_pointer":"/type","event_properties_pointer":"/properties",
            "ignored_notification_projection":"properties"
        });
        let mut profile = json!({
            "schema_version":ryeos_engine::structured_session_profile::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION,
            "transport":"http_sse",
            "http_sse":http_sse,
            "configuration_authority":"immutable_argv",
            "workload_realization_id":"fixture-http",
            "workload_executable":"python3",
            "workload_args":["-c",HTTP_FIXTURE_SERVER],
            "workload_home_env":"FIXTURE_HOME",
            "required_process_environment":[],
            "workload_client":null,
            "baseline_config":"baseline.conf",
            "baseline_destination":"fixture.conf",
            "auxiliary_configs":[],
            "runtime_configs":[],
            "configuration_absence":{"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]},
            "external_candidate":null,
            "portable_state":null,
            "credential_subject":null,
            "initialization":[],
            "recovery":null,
            "route_sets":{"session":["session.read","session.start"]},
            "ignored_notifications":[],
            "server_requests":[]
        });
        profile["routes"] = json!([{
            "id":"session.start",
            "method":"session.start",
            "effect_class":"session_mutation",
            "http_method":"POST",
            "http_path":"/session",
            "http_body_schema":"empty.json",
            "http_path_parameters":{},
            "request_schema":"empty.json",
            "response_schema":"start.json",
            "fixed_params":{},
            "workspace_fields":[],
            "forbidden_non_null_fields":[],
            "response_predicates":[],
            "observations":[],
            "result_retention":"ephemeral",
            "ceremony":null,
            "session_binding":{
                "action":"bind_new",
                "request_field":null,
                "response_pointer":"/result/session_id"
            }
        },{
            "id":"session.read",
            "method":"session.read",
            "audience":"runtime",
            "effect_class":"pure_read",
            "http_method":"GET",
            "http_path":"/session/{session_id}",
            "http_body_schema":"empty.json",
            "http_path_parameters":{"session_id":{"source":"bound_session"}},
            "request_schema":"empty.json",
            "response_schema":"read.json",
            "fixed_params":{},
            "workspace_fields":[],
            "forbidden_non_null_fields":[],
            "response_predicates":[],
            "observations":[],
            "result_retention":"ephemeral",
            "ceremony":null,
            "session_binding":{
                "action":"require",
                "request_field":"session_id",
                "response_pointer":null
            }
        }]);
        profile["notifications"] = json!([{
            "method":"session.created",
            "schema":"event.json",
            "upstream_session_pointer":null,
            "event_type":"session.created",
            "durable":true,
            "payload":{"op":"object","fields":{
                "session_id":{"op":"pointer","pointer":"/message/params/sessionID"}
            }},
            "observations":[],
            "ceremony_clear":false
        }]);
        serde_json::from_value(profile).unwrap()
    }

    #[test]
    fn configuration_absence_refuses_before_any_workload_spawn() {
        let root = tempfile::tempdir().unwrap();
        let forbidden = root.path().join("ambient-config");
        std::fs::write(&forbidden, b"private input must not be read").unwrap();
        let mut profile = gating_approval_profile();
        profile.configuration_absence.absolute_paths = vec![forbidden.to_str().unwrap().into()];
        let (_, controls) = sync_channel(1);
        let (results, _) = sync_channel(1);
        let mut lifecycle = BridgeLifecycle::default();
        let error = StructuredWorkload::start(
            &mut lifecycle,
            "/deliberately-absent-executable",
            root.path().to_str().unwrap(),
            root.path().to_str().unwrap(),
            profile,
            "session".into(),
            HashSet::new(),
            HashMap::new(),
            Arc::new(Mutex::new(EventQueue::default())),
            controls,
            results,
            "unused",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .err()
        .expect("present ambient configuration must refuse");
        assert!(
            error
                .to_string()
                .contains("configuration absence requires an absent entry")
        );
        assert!(lifecycle.process.is_none());
        assert!(lifecycle.diagnostics.is_none());
        assert!(lifecycle.executable_authorities.is_empty());
    }

    #[test]
    fn startup_failure_retains_child_and_diagnostic_owners() {
        let root = tempfile::tempdir().unwrap();
        let mut profile = http_sse_profile();
        profile.workload_args = vec![
            "-c".to_owned(),
            "import sys; sys.stderr.buffer.write(b'private' * 400000); sys.stderr.buffer.flush()"
                .to_owned(),
        ];
        let (_, controls) = sync_channel(1);
        let (results, _) = sync_channel(1);
        let mut lifecycle = BridgeLifecycle::default();
        let result = StructuredWorkload::start(
            &mut lifecycle,
            "/usr/bin/python3",
            root.path().to_str().unwrap(),
            root.path().to_str().unwrap(),
            profile,
            "session".to_owned(),
            HashSet::new(),
            HashMap::new(),
            Arc::new(Mutex::new(EventQueue::default())),
            controls,
            results,
            "python3",
            None,
            &BTreeMap::new(),
            Vec::new(),
        );
        assert!(result.is_err(), "missing HTTP listener must fail startup");
        assert!(lifecycle.process.is_some());
        assert!(lifecycle.diagnostics.is_some());
        let observed = lifecycle.shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE));
        assert!(observed.settled(), "{observed:?}");
    }

    #[test]
    fn refused_workload_notification_leaves_a_bounded_method_only_event() {
        let root = tempfile::tempdir().unwrap();
        let mut profile = gating_approval_profile();
        profile.workload_args = vec![
            "-c".to_owned(),
            "printf '%s\\n' '{\"ready\":true}'; IFS= read -r value".to_owned(),
        ];
        let (_, controls) = sync_channel(1);
        let (results, _) = sync_channel(1);
        let events = Arc::new(Mutex::new(EventQueue::default()));
        let mut lifecycle = BridgeLifecycle::default();
        let mut workload = StructuredWorkload::start(
            &mut lifecycle,
            "/bin/sh",
            root.path().to_str().unwrap(),
            root.path().to_str().unwrap(),
            profile,
            "session".to_owned(),
            HashSet::new(),
            HashMap::new(),
            Arc::clone(&events),
            controls,
            results,
            "/bin/sh",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let error = workload
            .route(json!({
                "method":"turn/moderationMetadata",
                "params":{"body":"credential-bearing-payload"}
            }))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unknown structured-session notification `turn/moderationMetadata`")
        );
        assert!(error.downcast_ref::<RefusalClass>().is_some());
        let (batch, _, _) = events
            .lock()
            .unwrap()
            .take_batch(128, 1, None)
            .unwrap()
            .expect("refusal must be queued for the daemon");
        let event = &batch["events"][0];
        assert_eq!(event["event_type"], "bridge.refused");
        assert_eq!(event["payload"]["class"], "unknown_notification");
        assert_eq!(event["payload"]["method"], "turn/moderationMetadata");
        let wire = serde_json::to_string(&batch).unwrap();
        assert!(!wire.contains("credential-bearing-payload"));
        assert!(wire.len() < 2_048);

        // A method that is not a plain identifier is never echoed.
        assert!(
            refused_method_label(&json!({"method":"bad method with spaces and \"quotes\""}))
                .is_none()
        );
        assert!(refused_method_label(&json!({"method":"x".repeat(129)})).is_none());
        assert!(
            lifecycle
                .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
                .settled()
        );
    }

    #[test]
    fn exit_observation_does_not_lock_protocol_state_or_escalate() {
        let root = tempfile::tempdir().unwrap();
        let mut profile = gating_approval_profile();
        profile.workload_args = vec![
            "-c".to_owned(),
            "trap '' TERM; printf '%s\\n' '{\"ready\":true}'; IFS= read -r value".to_owned(),
        ];
        let (_, controls) = sync_channel(1);
        let (results, _) = sync_channel(1);
        let mut lifecycle = BridgeLifecycle::default();
        let workload = StructuredWorkload::start(
            &mut lifecycle,
            "/bin/sh",
            root.path().to_str().unwrap(),
            root.path().to_str().unwrap(),
            profile,
            "session".to_owned(),
            HashSet::new(),
            HashMap::new(),
            Arc::new(Mutex::new(EventQueue::default())),
            controls,
            results,
            "/bin/sh",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            workload
                .incoming
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap(),
            json!({"ready":true})
        );
        let app = Arc::new(Mutex::new(workload));
        let _held_protocol_lock = app.lock().unwrap();
        let timer = lillux::time::MonotonicTimer::start();
        let observed =
            lifecycle.shutdown_until(MonotonicDeadline::after(Duration::from_millis(30)));
        assert!(!observed.settled());
        assert!(!observed.child_reaped);
        assert!(timer.elapsed() < Duration::from_secs(1));
        assert!(lifecycle.process().unwrap().try_exit().unwrap().is_none());
        assert!(lifecycle.diagnostics.is_some());
        // Test-only cleanup owns this disposable direct child. The production
        // bridge deliberately does not perform this forceful escalation.
        assert!(
            lifecycle
                .process()
                .unwrap()
                .kill_exact_child_until(MonotonicDeadline::after(Duration::from_secs(2)))
                .unwrap()
                .is_some()
        );
        assert!(
            lifecycle
                .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
                .settled()
        );
    }

    #[test]
    fn http_sse_transport_binds_sessions_and_streams_events() {
        let root = tempfile::tempdir().unwrap();
        let workload_home = root.path().join("home");
        std::fs::create_dir(&workload_home).unwrap();
        let profile = http_sse_profile();
        let schemas = HashMap::from([
            ("empty.json".to_owned(), json!({"type":"object"})),
            (
                "start.json".to_owned(),
                json!({"type":"object","required":["session_id"],"properties":{
                    "session_id":{"type":"string"}
                },"additionalProperties":false}),
            ),
            (
                "read.json".to_owned(),
                json!({"type":"object","required":["ok","path"],"properties":{
                    "ok":{"const":true},"path":{"type":"string"}
                },"additionalProperties":false}),
            ),
            ("event.json".to_owned(), json!({"type":"object"})),
            (
                "health.json".to_owned(),
                json!({"type":"object","additionalProperties":true}),
            ),
        ]);
        let events = Arc::new(Mutex::new(EventQueue::default()));
        let (control_sender, controls) = sync_channel(1);
        let (result_sender, results) = sync_channel(1);
        let _results = results;
        let _control_keepalive = control_sender;
        let mut lifecycle = BridgeLifecycle::default();
        let mut workload = StructuredWorkload::start(
            &mut lifecycle,
            "/usr/bin/python3",
            root.path().to_str().unwrap(),
            workload_home.to_str().unwrap(),
            profile,
            "session".to_owned(),
            HashSet::from([
                RouteEffectClass::SessionMutation,
                RouteEffectClass::PureRead,
            ]),
            schemas,
            Arc::clone(&events),
            controls,
            result_sender,
            "python3",
            None,
            &BTreeMap::new(),
            Vec::new(),
        )
        .unwrap();
        let workspace = root.path().to_str().unwrap().to_owned();
        let started = workload
            .handle(json!({"route_id":"session.start","payload":{}}), &workspace)
            .unwrap();
        assert_eq!(started["response"]["result"]["session_id"], "ses_fixture");
        assert_eq!(workload.bound_session_id.as_deref(), Some("ses_fixture"));
        let deadline = MonotonicDeadline::after(Duration::from_secs(10));
        loop {
            workload.drain_incoming().unwrap();
            let observed = events.lock().unwrap().events.iter().any(|event| {
                event["event_type"] == "session.created"
                    && event["payload"]["session_id"] == "ses_fixture"
            });
            if observed {
                break;
            }
            assert!(
                !deadline.has_elapsed(),
                "structured workload event stream did not deliver the durable session event"
            );
            lillux::time::sleep(Duration::from_millis(50));
        }
        let read = workload
            .handle_control(json!({
                "kind":"runtime_route",
                "route_id":"session.read",
                "payload":{}
            }))
            .unwrap();
        assert_eq!(read["response"]["result"]["path"], "/session/ses_fixture");
        assert!(
            lifecycle
                .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
                .settled()
        );
    }

    fn null_approval_responses() -> ApprovalResponses {
        let response = |label: &str| ApprovalResponse {
            reply: ValueTemplate::Literal { value: Value::Null },
            worker_option_label: label.to_owned(),
            worker_option_scope: WorkerOptionScope::Once,
        };
        ApprovalResponses {
            accept: response("accept"),
            decline: response("decline"),
            expire: response("decline"),
        }
    }

    #[test]
    fn approval_without_reviewable_command_is_deny_only() {
        let rule = ServerRequestRule {
            method: "approval".to_owned(),
            schema: "approval.json".to_owned(),
            operation_class: "command".to_owned(),
            correlation: ServerRequestCorrelation {
                upstream_session_pointer: "/message/session".to_owned(),
                operation_pointer: "/message/operation".to_owned(),
            },
            responses: null_approval_responses(),
            deny_only: false,
            permission_delta_fields: Vec::new(),
            reply_http_path: None,
            grant_pointers: Vec::new(),
            review_content: None,
            on_expiry: ExpiryAction::ExpireReply,
            pause_lifetime_seconds: None,
            match_exclude_pointers: Vec::new(),
            required_review_fields: vec!["/message/params/command".to_owned()],
            display: ValueTemplate::Literal { value: Value::Null },
        };
        assert!(!approval_accept_allowed(
            &rule,
            &json!({"message":{"params":{"command":null}}})
        ));
        assert!(approval_accept_allowed(
            &rule,
            &json!({"message":{"params":{"command":"cargo test"}}})
        ));
    }

    #[test]
    fn approval_expiry_is_inside_route_deadline_and_retains_exact_correlation() {
        assert!(ROUTE_CALL_TIMEOUT > APPROVAL_TTL);
        assert!(SERVER_REQUEST_REPLY_TIMEOUT < ROUTE_CALL_TIMEOUT);
        assert!(SERVER_REQUEST_REPLY_TIMEOUT < APPROVAL_TTL);
        let rule = ServerRequestRule {
            method: "approval/request".to_owned(),
            schema: "approval.json".to_owned(),
            operation_class: "command".to_owned(),
            correlation: ServerRequestCorrelation {
                upstream_session_pointer: "/message/params/session".to_owned(),
                operation_pointer: "/message/params/operation".to_owned(),
            },
            responses: null_approval_responses(),
            deny_only: false,
            permission_delta_fields: Vec::new(),
            reply_http_path: None,
            grant_pointers: Vec::new(),
            review_content: None,
            on_expiry: ExpiryAction::ExpireReply,
            pause_lifetime_seconds: None,
            match_exclude_pointers: Vec::new(),
            required_review_fields: Vec::new(),
            display: ValueTemplate::Literal { value: Value::Null },
        };
        let message = json!({
            "id":"approval-one",
            "method":"approval/request",
            "params":{"session":"session-one","operation":"operation-one"}
        });
        let context = json!({"message":message.clone()});
        let replies = FixedApprovalReplies::at_arrival(&rule, &context).unwrap();
        let event = approval_expired_event(&rule, &context, &replies.expire).unwrap();
        assert_eq!(event["event_type"], "approval.expired");
        assert_eq!(event["payload"]["request_id"], "approval-one");
        assert_eq!(event["payload"]["upstream_session_id"], "session-one");
        assert_eq!(event["payload"]["operation_id"], "operation-one");
        assert_eq!(
            event["payload"]["request_digest"],
            ryeos_state::objects::canonical_value_digest(&message).unwrap()
        );
        assert_eq!(
            event["payload"]["reply_digest"],
            ryeos_state::objects::canonical_value_digest(&Value::Null).unwrap()
        );
        assert_eq!(event["payload"]["worker_option_label"], "decline");
        assert_eq!(event["payload"]["worker_option_scope"], "once");
    }

    #[test]
    fn workload_executable_comes_only_from_the_selected_sealed_realization() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("fixture-worker");
        std::fs::write(&executable, b"fixture").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o500)).unwrap();
        let sealed = serde_json::to_string(&json!([{
            "id":"fixture",
            "kind":"file",
            "mode":"pinned",
            "manifest_hash":"a".repeat(64),
            "entry_count":1,
            "total_bytes":7,
            "mount_root": "project",
            "mount":"fixture-worker"
        }]))
        .unwrap();
        let (descriptor, argv0, authorities) = resolve_pinned_executable(
            root.path(),
            &sealed,
            "fixture",
            std::path::Path::new("fixture-worker"),
        )
        .unwrap();
        assert!(descriptor.starts_with("/proc/self/fd"));
        assert!(argv0.starts_with("/proc/self/fd"));
        assert_eq!(argv0.file_name().unwrap(), "fixture-worker");
        assert_eq!(authorities.len(), 2);
        assert!(
            resolve_pinned_executable(
                root.path(),
                &sealed,
                "other",
                std::path::Path::new("fixture-worker")
            )
            .is_err()
        );
        assert!(
            resolve_pinned_executable(
                root.path(),
                &sealed,
                "fixture",
                std::path::Path::new("nested/fixture-worker")
            )
            .is_err(),
            "a file realization must not discard an executable-member prefix"
        );
    }

    #[test]
    fn captured_single_file_is_a_workload_executable_and_nothing_else_captured_is() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("fixture-worker");
        std::fs::write(&executable, b"fixture").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o500)).unwrap();
        let sealed = |kind: &str, mode: &str, entries: u64| {
            serde_json::to_string(&json!([{
                "id":"fixture",
                "kind":kind,
                "mode":mode,
                "manifest_hash":"a".repeat(64),
                "entry_count":entries,
                "total_bytes":7,
                "mount_root":"project",
                "mount":"fixture-worker"
            }]))
            .unwrap()
        };
        let resolve = |sealed: &str| {
            resolve_pinned_executable(
                root.path(),
                sealed,
                "fixture",
                std::path::Path::new("fixture-worker"),
            )
        };
        let (descriptor, argv0, authorities) = resolve(&sealed("file", "captured", 1)).unwrap();
        assert_eq!(std::fs::read(descriptor).unwrap(), b"fixture");
        assert_eq!(argv0.file_name().unwrap(), "fixture-worker");
        assert_eq!(authorities.len(), 2);
        assert!(
            resolve(&sealed("file", "captured", 2)).is_err(),
            "a captured file manifest holds exactly one entry"
        );
        assert!(
            resolve(&sealed("file", "captured", 0)).is_err(),
            "an empty captured manifest is not an executable"
        );
        assert!(
            resolve(&sealed("tree", "captured", 1)).is_err(),
            "a captured tree is never a workload executable"
        );
        assert!(resolve(&sealed("file", "pinned", 1)).is_ok());
    }

    #[test]
    fn tree_workload_executable_uses_a_canonical_descriptor_walk() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let runtime = project.join("runtime");
        std::fs::create_dir_all(runtime.join("bin")).unwrap();
        let executable = runtime.join("bin/program");
        std::fs::write(&executable, b"nested executable").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o500)).unwrap();
        symlink("program", runtime.join("bin/program-link")).unwrap();
        let sealed = pinned_content_fixture("runtime", "project").to_string();

        let (descriptor, argv0, authorities) = resolve_pinned_executable(
            &project,
            &sealed,
            "fixture",
            std::path::Path::new("bin/program"),
        )
        .unwrap();
        assert_eq!(std::fs::read(descriptor).unwrap(), b"nested executable");
        assert!(argv0.ends_with("runtime/bin/program"));
        assert_eq!(authorities.len(), 2);
        assert!(
            resolve_pinned_executable(
                &project,
                &sealed,
                "fixture",
                std::path::Path::new("program")
            )
            .is_err(),
            "tree lookup must not flatten a nested executable member"
        );
        assert!(
            resolve_pinned_executable(
                &project,
                &sealed,
                "fixture",
                std::path::Path::new("bin/program-link")
            )
            .is_err(),
            "tree lookup must not follow an executable symlink"
        );

        for invalid in [
            "/bin/program",
            "../program",
            "bin/../program",
            "bin//program",
            "bin/./program",
            "bin\\program",
        ] {
            assert!(
                resolve_pinned_executable(
                    &project,
                    &sealed,
                    "fixture",
                    std::path::Path::new(invalid)
                )
                .is_err(),
                "non-canonical executable member reached the descriptor walk: {invalid:?}"
            );
        }
    }

    fn pinned_content_fixture(mount: &str, mount_root: &str) -> Value {
        json!([{
            "id":"fixture", "kind":"tree", "mode":"pinned",
            "manifest_hash":"a".repeat(64), "entry_count":4, "total_bytes":16,
            "mount_root":mount_root, "mount":mount
        }])
    }

    #[test]
    fn pinned_content_paths_preserve_search_order_and_retain_resource_authority() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let mount = project.join("runtime");
        std::fs::create_dir_all(mount.join("bin")).unwrap();
        std::fs::create_dir(mount.join("helpers")).unwrap();
        std::fs::write(mount.join("worker"), b"worker").unwrap();
        std::fs::set_permissions(mount.join("worker"), std::fs::Permissions::from_mode(0o500))
            .unwrap();
        std::fs::write(mount.join("resource"), b"retained").unwrap();
        let sealed = pinned_content_fixture("runtime", "project").to_string();
        let (executable, argv0, workload_handles) =
            resolve_pinned_executable(&project, &sealed, "fixture", std::path::Path::new("worker"))
                .unwrap();
        let search = json!([
            {"realization_id":"fixture", "relative_directory":"helpers"},
            {"realization_id":"fixture", "relative_directory":"bin"}
        ])
        .to_string();
        let (path, search_handles) =
            resolve_pinned_executable_search(&project, &sealed, Some(&search)).unwrap();
        let bindings = descriptor_environment_fixture(json!({
            "FIXTURE_RESOURCE":{
                "kind":"realization_path", "realization_id":"fixture",
                "relative_path":"resource", "path_kind":"file"
            }
        }));
        let (environment, environment_handles) =
            resolve_session_process_environment(&project, &project, &sealed, Some(&bindings))
                .unwrap();
        // All returned paths remain tied to the original admitted handles,
        // including argv[0]'s adjacent resources, not a replacement pathname.
        std::fs::rename(&project, root.path().join("retained")).unwrap();
        std::fs::create_dir(&project).unwrap();
        assert_eq!(std::fs::read(executable).unwrap(), b"worker");
        assert_eq!(
            std::fs::read(argv0.parent().unwrap().join("resource")).unwrap(),
            b"retained"
        );
        assert_eq!(
            std::fs::read(&environment["FIXTURE_RESOURCE"]).unwrap(),
            b"retained"
        );
        let directories = path
            .as_ref()
            .unwrap()
            .split(':')
            .map(|path| std::fs::canonicalize(path).unwrap())
            .collect::<Vec<_>>();
        assert!(directories[0].ends_with("runtime/helpers"));
        assert!(directories[1].ends_with("runtime/bin"));
        assert_eq!(
            (
                workload_handles.len(),
                search_handles.len(),
                environment_handles.len()
            ),
            (2, 2, 1)
        );
    }

    #[test]
    fn pinned_content_paths_never_substitute_project_content_for_runtime_mounts() {
        let project = tempfile::tempdir().unwrap();
        // A unique mount avoids relying on whether the machine already has a
        // runtime root. This fixture deliberately exists only in the project.
        let mount = project.path().file_name().unwrap().to_str().unwrap();
        std::fs::create_dir(project.path().join(mount)).unwrap();
        std::fs::write(project.path().join(mount).join("worker"), b"worker").unwrap();
        std::fs::set_permissions(
            project.path().join(mount).join("worker"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let sealed = pinned_content_fixture(mount, "execution_runtime").to_string();
        let search = json!([{"realization_id":"fixture", "relative_directory":"."}]).to_string();
        let bindings = descriptor_environment_fixture(json!({"FIXTURE_RESOURCE":{
            "kind":"realization_path", "realization_id":"fixture",
            "relative_path":"worker", "path_kind":"file"
        }}));
        assert!(
            resolve_pinned_executable(
                project.path(),
                &sealed,
                "fixture",
                std::path::Path::new("worker")
            )
            .is_err()
        );
        assert!(resolve_pinned_executable_search(project.path(), &sealed, Some(&search)).is_err());
        assert!(
            resolve_session_process_environment(
                project.path(),
                project.path(),
                &sealed,
                Some(&bindings)
            )
            .is_err()
        );
    }

    #[test]
    fn private_descriptor_delivery_resolves_runtime_mounts_only_from_its_exact_root() {
        let runtime = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(runtime.path().join("runtime/bin")).unwrap();
        std::fs::write(runtime.path().join("runtime/worker"), b"worker").unwrap();
        std::fs::set_permissions(
            runtime.path().join("runtime/worker"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let sealed = pinned_content_fixture("runtime", "execution_runtime").to_string();
        let delivery = ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot;
        let (executable, argv0, executable_handles) = resolve_pinned_executable_with_delivery(
            runtime.path(),
            &sealed,
            "fixture",
            std::path::Path::new("worker"),
            delivery,
            &RetainedRealizationFiles::default(),
        )
        .unwrap();
        let search = json!([{"realization_id":"fixture", "relative_directory":"bin"}]).to_string();
        let (path, search_handles) = resolve_pinned_executable_search_with_delivery(
            runtime.path(),
            &sealed,
            Some(&search),
            delivery,
        )
        .unwrap();
        let bindings = descriptor_environment_fixture(json!({"FIXTURE_RESOURCE":{
            "kind":"realization_path", "realization_id":"fixture",
            "relative_path":"worker", "path_kind":"file"
        }}));
        let (environment, environment_handles, _) =
            resolve_session_process_environment_with_delivery(
                runtime.path(),
                runtime.path(),
                &sealed,
                Some(&bindings),
                delivery,
                &RetainedRealizationFiles::default(),
                None,
            )
            .unwrap();

        assert_eq!(std::fs::read(executable).unwrap(), b"worker");
        assert!(argv0.starts_with("/proc/self/fd"));
        assert!(path.unwrap().starts_with("/proc/self/fd"));
        assert_eq!(
            std::fs::read(&environment["FIXTURE_RESOURCE"]).unwrap(),
            b"worker"
        );
        assert_eq!(
            (
                executable_handles.len(),
                search_handles.len(),
                environment_handles.len()
            ),
            (2, 1, 1)
        );
    }

    fn delivered_file_authority(
        directory: &std::path::Path,
        mode: u32,
    ) -> (lillux::InheritedDescriptorAuthority, std::path::PathBuf) {
        let path = directory.join("harness");
        std::fs::write(&path, b"worker").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (
            lillux::secure_fs::inherited_readable_duplicate_of_open_regular_file(&file).unwrap(),
            path,
        )
    }

    fn delivered_file_fixture() -> String {
        json!([{
            "id":"fixture", "kind":"file", "mode":"pinned",
            "manifest_hash":"a".repeat(64), "entry_count":1, "total_bytes":6,
            "mount_root":"project", "mount":"bin/worker"
        }])
        .to_string()
    }

    #[test]
    fn a_realization_delivered_as_its_own_descriptor_needs_no_root_or_view() {
        use std::os::unix::fs::MetadataExt as _;
        let source = tempfile::tempdir().unwrap();
        let (authority, source_path) = delivered_file_authority(source.path(), 0o500);
        let retained =
            RetainedRealizationFiles::from_authorities([("fixture".to_owned(), authority)]);
        let sealed = delivered_file_fixture();
        // No root exists anywhere: the descriptor is the whole realization.
        let absent_root = source.path().join("no-such-root");
        let delivery = ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot;
        let (executable, argv0, handles) = resolve_pinned_executable_with_delivery(
            &absent_root,
            &sealed,
            "fixture",
            std::path::Path::new("worker"),
            delivery,
            &retained,
        )
        .unwrap();
        assert!(executable.starts_with("/proc/self/fd"));
        assert_eq!(argv0, executable);
        assert_eq!(handles.len(), 1);
        // Running the descriptor path runs the very inode of the source.
        assert_eq!(
            std::fs::metadata(&executable).unwrap().ino(),
            std::fs::metadata(&source_path).unwrap().ino()
        );
        let bindings = descriptor_environment_fixture(json!({"FIXTURE_FILE":{
            "kind":"realization_path", "realization_id":"fixture",
            "relative_path":".", "path_kind":"file"
        }}));
        let (environment, environment_handles, _) =
            resolve_session_process_environment_with_delivery(
                source.path(),
                &absent_root,
                &sealed,
                Some(&bindings),
                delivery,
                &retained,
                None,
            )
            .unwrap();
        assert_eq!(environment["FIXTURE_FILE"], executable.to_str().unwrap());
        assert_eq!(environment_handles.len(), 1);
        assert_eq!(
            std::fs::read(&environment["FIXTURE_FILE"]).unwrap(),
            b"worker"
        );
    }

    #[test]
    fn a_delivered_file_refuses_a_name_mismatch_a_non_executable_and_a_sub_path() {
        let source = tempfile::tempdir().unwrap();
        let (authority, _) = delivered_file_authority(source.path(), 0o500);
        let retained =
            RetainedRealizationFiles::from_authorities([("fixture".to_owned(), authority)]);
        let sealed = delivered_file_fixture();
        let delivery = ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot;
        assert!(
            resolve_pinned_executable_with_delivery(
                source.path(),
                &sealed,
                "fixture",
                std::path::Path::new("other"),
                delivery,
                &retained,
            )
            .is_err()
        );
        let plain = tempfile::tempdir().unwrap();
        let (data_only, _) = delivered_file_authority(plain.path(), 0o400);
        let retained =
            RetainedRealizationFiles::from_authorities([("fixture".to_owned(), data_only)]);
        assert!(
            resolve_pinned_executable_with_delivery(
                source.path(),
                &sealed,
                "fixture",
                std::path::Path::new("worker"),
                delivery,
                &retained,
            )
            .is_err()
        );
        for (relative, kind) in [("sub", "file"), (".", "directory")] {
            let bindings = descriptor_environment_fixture(json!({"FIXTURE_FILE":{
                "kind":"realization_path", "realization_id":"fixture",
                "relative_path":relative, "path_kind":kind
            }}));
            assert!(
                resolve_session_process_environment_with_delivery(
                    source.path(),
                    source.path(),
                    &sealed,
                    Some(&bindings),
                    delivery,
                    &retained,
                    None,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn pinned_content_paths_refuse_unsafe_search_and_environment_endpoints() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("runtime")).unwrap();
        std::fs::write(project.path().join("runtime/file"), b"file").unwrap();
        std::os::unix::fs::symlink("file", project.path().join("runtime/link")).unwrap();
        let sealed = pinned_content_fixture("runtime", "project");
        for relative in ["../runtime", "/runtime", "file", "link"] {
            let search =
                json!([{"realization_id":"fixture", "relative_directory":relative}]).to_string();
            assert!(
                resolve_pinned_executable_search(
                    project.path(),
                    &sealed.to_string(),
                    Some(&search)
                )
                .is_err(),
                "{relative}"
            );
        }
        let search = json!([{"realization_id":"fixture", "relative_directory":"."}]);
        let duplicates = json!([search[0], search[0]]).to_string();
        assert!(
            resolve_pinned_executable_search(
                project.path(),
                &sealed.to_string(),
                Some(&duplicates)
            )
            .is_err()
        );
        for (field, value) in [("kind", "file"), ("mode", "captured"), ("id", "absent")] {
            let mut changed = sealed.clone();
            changed[0][field] = json!(value);
            assert!(
                resolve_pinned_executable_search(
                    project.path(),
                    &changed.to_string(),
                    Some(&search.to_string())
                )
                .is_err()
            );
        }
        for (relative, kind) in [
            ("link", "file"),
            ("file", "directory"),
            (".", "file"),
            ("../file", "file"),
        ] {
            let bindings = descriptor_environment_fixture(json!({"FIXTURE_RESOURCE":{
                "kind":"realization_path", "realization_id":"fixture",
                "relative_path":relative, "path_kind":kind
            }}));
            assert!(
                resolve_session_process_environment(
                    project.path(),
                    project.path(),
                    &sealed.to_string(),
                    Some(&bindings)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn templates_copy_only_explicit_bounded_fields() {
        let template = ValueTemplate::Object {
            fields: BTreeMap::from([
                (
                    "id".to_owned(),
                    ValueTemplate::Pointer {
                        pointer: "/result/id".to_owned(),
                        optional: false,
                        max_string_bytes: 16,
                    },
                ),
                (
                    "kind".to_owned(),
                    ValueTemplate::Literal {
                        value: json!("fixture"),
                    },
                ),
            ]),
        };
        let output = evaluate_template(
            &template,
            &json!({"result":{"id":"one","secret":"not-copied"}}),
        )
        .unwrap();
        assert_eq!(output, json!({"id":"one","kind":"fixture"}));
        assert!(!output.to_string().contains("not-copied"));
    }

    #[test]
    fn runtime_configuration_verification_is_read_only_and_refuses_drift() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let destination = root.path().join("mounted");
        std::fs::write(&source, b"policy=[]\n").unwrap();
        assert!(verify_runtime_configuration(&source, &destination).is_err());
        assert!(!destination.exists());
        std::fs::write(&destination, b"policy=[]\n").unwrap();
        // Even exact bytes on an ordinary writable filesystem are not an
        // admitted namespace configuration. Native coverage exercises success.
        assert!(verify_runtime_configuration(&source, &destination).is_err());
        std::fs::write(&destination, b"policy=[1]\n").unwrap();
        assert!(
            verify_runtime_configuration(&source, &destination)
                .unwrap_err()
                .to_string()
                .contains("differs from admitted source")
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"policy=[1]\n");
        std::fs::write(&destination, b"policy=[]\n").unwrap();
        let link = root.path().join("symlink");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(verify_runtime_configuration(&link, &destination).is_err());
        assert!(verify_runtime_configuration(&source, &link).is_err());
        std::fs::write(&source, b"").unwrap();
        std::fs::write(&destination, b"").unwrap();
        assert!(verify_runtime_configuration(&source, &destination).is_err());
        let oversized = vec![b'x'; ryeos_state::objects::MAX_SESSION_CONFIGURATION_FILE_BYTES + 1];
        std::fs::write(&source, &oversized).unwrap();
        std::fs::write(&destination, &oversized).unwrap();
        assert!(verify_runtime_configuration(&source, &destination).is_err());
    }

    #[test]
    fn compatibility_baseline_verification_preserves_the_daemon_prepared_file() {
        use std::os::unix::fs::MetadataExt as _;

        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("admitted.conf");
        let destination = root.path().join("runtime.conf");
        std::fs::write(&source, b"policy = \"fixed\"\n").unwrap();
        std::fs::write(&destination, b"policy = \"fixed\"\n").unwrap();
        // Source-overlay mode and private-seed mode are both valid. Checking
        // the inode also catches unnecessary atomic replacement without
        // requiring this unit test to create a kernel mount namespace.
        for mode in [0o644, 0o400] {
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(mode)).unwrap();
            let before = std::fs::metadata(&destination).unwrap();
            verify_compatibility_baseline_config(root.path(), &source, "runtime.conf").unwrap();
            let after = std::fs::metadata(&destination).unwrap();
            assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
            assert_eq!(after.permissions().mode() & 0o777, mode);
        }
    }

    #[test]
    fn compatibility_baseline_verification_refuses_missing_divergent_or_oversized_state() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("admitted.conf");
        let destination = root.path().join("runtime.conf");
        std::fs::write(&source, b"policy = \"fixed\"\n").unwrap();
        assert!(
            verify_compatibility_baseline_config(root.path(), &source, "runtime.conf").is_err()
        );
        assert!(!destination.exists());
        std::fs::write(&destination, b"workload = \"state\"\n").unwrap();
        assert!(
            verify_compatibility_baseline_config(root.path(), &source, "runtime.conf").is_err()
        );
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"workload = \"state\"\n"
        );
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&destination, vec![b'x'; 64 * 1024 + 1]).unwrap();
        assert!(
            verify_compatibility_baseline_config(root.path(), &source, "runtime.conf").is_err()
        );
        assert_eq!(
            std::fs::metadata(&destination).unwrap().len(),
            64 * 1024 + 1
        );
    }

    #[test]
    fn compatibility_baseline_rejects_a_link_without_touching_its_target() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("admitted.conf");
        let target = root.path().join("workload.conf");
        std::fs::write(&source, b"policy = \"fixed\"\n").unwrap();
        std::fs::write(&target, b"workload = \"state\"\n").unwrap();
        std::os::unix::fs::symlink("workload.conf", root.path().join("runtime.conf")).unwrap();

        assert!(
            verify_compatibility_baseline_config(root.path(), &source, "runtime.conf").is_err()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"workload = \"state\"\n");
    }

    #[test]
    fn structured_workload_creates_owner_only_files_and_directories() {
        let root = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("touch child-file && mkdir child-dir")
            .current_dir(root.path());
        // Prove the structured-session hook wins over a permissive mask
        // installed by an earlier child-only hook.
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o000);
                Ok(())
            });
        }
        lillux::configure_owner_private_creation_mask(&mut command);
        assert!(command.status().unwrap().success());
        assert_eq!(
            std::fs::metadata(root.path().join("child-file"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(root.path().join("child-dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn live_profile_home_protection_uses_the_pinned_root_as_the_boundary() {
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("child");
        std::fs::create_dir(&child).unwrap();
        let writable = child.join("state");
        let read_only = root.path().join("baseline");
        std::fs::write(&writable, b"state").unwrap();
        std::fs::write(&read_only, b"baseline").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o444)).unwrap();

        protect_profile_home(root.path()).unwrap();
        assert_eq!(
            std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&child).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(&writable).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::metadata(&read_only).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }

    #[test]
    fn live_profile_home_protection_never_follows_links() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("home");
        let target = parent.path().join("target");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(&target, b"outside").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink("../target", root.join("link")).unwrap();

        protect_profile_home(&root).unwrap();
        assert!(
            std::fs::symlink_metadata(root.join("link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn control_descriptor_is_close_on_exec() {
        use std::os::fd::AsRawFd as _;
        let (left, _right) = UnixStream::pair().unwrap();
        lillux::protect_descriptor_from_exec(&left).unwrap();
        // SAFETY: F_GETFD only observes the borrowed descriptor.
        let flags = unsafe { libc::fcntl(left.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }

    #[test]
    fn session_binding_rejects_cross_session_and_unbound_routes() {
        let require = SessionBindingRule {
            action: SessionBindingAction::Require,
            request_field: Some("sessionKey".to_owned()),
            response_pointer: None,
        };
        assert!(prepare_session_binding(Some(&require), &None, &mut json!({}), true).is_err());
        let bound = Some("session-one".to_owned());
        assert!(
            prepare_session_binding(
                Some(&require),
                &bound,
                &mut json!({"sessionKey":"session-two"}),
                true,
            )
            .is_err()
        );
        let mut params = json!({});
        assert_eq!(
            prepare_session_binding(Some(&require), &bound, &mut params, true).unwrap(),
            Some("session-one".to_owned())
        );
        assert_eq!(params, json!({"sessionKey":"session-one"}));
    }

    #[test]
    fn recovery_binding_requires_the_exact_returned_session() {
        let recovery = SessionBindingRule {
            action: SessionBindingAction::BindExpected,
            request_field: Some("sessionKey".to_owned()),
            response_pointer: Some("/result/session/key".to_owned()),
        };
        let mut params = json!({"sessionKey":"session-one"});
        let expected = prepare_session_binding(Some(&recovery), &None, &mut params, true).unwrap();
        let mut bound = None;
        assert!(
            settle_session_binding(
                Some(&recovery),
                expected.as_deref(),
                &json!({"result":{"session":{"key":"session-two"}}}),
                &mut bound,
            )
            .is_err()
        );
        settle_session_binding(
            Some(&recovery),
            expected.as_deref(),
            &json!({"result":{"session":{"key":"session-one"}}}),
            &mut bound,
        )
        .unwrap();
        assert_eq!(bound.as_deref(), Some("session-one"));
    }

    #[test]
    fn session_process_environment_materializes_only_the_owned_runtime_view() {
        let root = tempfile::tempdir().unwrap();
        let bindings = BTreeMap::from([
            (
                "CARGO_HOME".to_owned(),
                ryeos_state::objects::SessionProcessEnvironmentValue::RuntimeViewDirectory {
                    relative_path: "cargo/home".to_owned(),
                },
            ),
            (
                "CARGO_NET_OFFLINE".to_owned(),
                ryeos_state::objects::SessionProcessEnvironmentValue::Literal {
                    value: "true".to_owned(),
                },
            ),
        ]);
        let encoded = descriptor_environment_fixture(serde_json::to_value(bindings).unwrap());
        let (resolved, handles) =
            resolve_session_process_environment(root.path(), root.path(), "[]", Some(&encoded))
                .unwrap();
        assert_eq!(
            resolved.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );
        assert!(
            resolved
                .get("CARGO_HOME")
                .is_some_and(|path| path.starts_with("/proc/self/fd/"))
        );
        assert_eq!(handles.len(), 1);
        assert!(
            root.path()
                .join(".ryeos/cache/ryeos-runtime/cargo/home")
                .is_dir()
        );
    }

    fn descriptor_environment_fixture(bindings: Value) -> String {
        json!({"bindings": bindings, "runtime_view_delivery": {"kind":"descriptor_workspace"}})
            .to_string()
    }

    #[test]
    fn mounted_runtime_view_delivery_never_creates_a_missing_prepared_source() {
        let root = tempfile::tempdir().unwrap();
        let encoded = json!({
            "bindings":{"CARGO_HOME":{"kind":"runtime_view_directory","relative_path":"cargo/home"}},
            "runtime_view_delivery":{"kind":"mounted_namespace","destinations":{"CARGO_HOME":"/ryeos/runtime-views/CARGO_HOME"}}
        }).to_string();
        let error =
            resolve_session_process_environment(root.path(), root.path(), "[]", Some(&encoded))
                .unwrap_err();
        assert!(
            error.to_string().contains("prepared runtime-view"),
            "{error:#}"
        );
        assert!(!root.path().join(".ryeos").exists());
        assert!(
            resolve_session_process_environment(root.path(), root.path(), "[]", Some("{}"))
                .is_err(),
            "raw authored bindings are not prepared launch delivery"
        );
    }

    fn secret_payload(values: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"schema": 1, "values": values})).unwrap()
    }

    fn secret_bindings() -> String {
        descriptor_environment_fixture(json!({
            "API_KEY": {"kind": "delivered_secret", "name": "API_KEY"},
            "PLAIN": {"kind": "literal", "value": "visible"}
        }))
    }

    #[test]
    fn session_secret_payload_decodes_within_its_bounds() {
        let secrets =
            decode_session_secret_payload(&secret_payload(json!({"API_KEY": "token-value"})))
                .unwrap();
        assert_eq!(secrets["API_KEY"].as_str(), "token-value");
    }

    #[test]
    fn session_secret_payload_refuses_bad_values_without_echoing_them() {
        let oversize =
            "v".repeat(ryeos_state::objects::MAX_SESSION_DELIVERED_SECRET_VALUE_BYTES + 1);
        for (payload, expected) in [
            (secret_payload(json!({"API_KEY": oversize})), "byte bound"),
            (
                secret_payload(json!({"API_KEY": "line\nbreak-secret"})),
                "control characters",
            ),
            (
                secret_payload(json!({"API_KEY": "nul\u{0}-secret"})),
                "control characters",
            ),
            (
                serde_json::to_vec(&json!({"schema": 2, "values": {"API_KEY": "x-secret"}}))
                    .unwrap(),
                "unsupported schema",
            ),
            (
                serde_json::to_vec(&json!({"schema": 1, "values": {}, "extra": "extra-secret"}))
                    .unwrap(),
                "malformed",
            ),
        ] {
            let error = decode_session_secret_payload(&payload)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
            for token in [
                "break-secret",
                "nul-secret",
                "x-secret",
                "extra-secret",
                "vvvv",
            ] {
                assert!(!error.contains(token), "{error}");
            }
        }
    }

    #[test]
    fn delivered_secret_binding_resolves_from_the_descriptor_only() {
        let root = tempfile::tempdir().unwrap();
        let delivered =
            decode_session_secret_payload(&secret_payload(json!({"API_KEY": "token-value"})))
                .unwrap();
        let (environment, handles, secrets) = resolve_session_process_environment_with_delivery(
            root.path(),
            root.path(),
            "[]",
            Some(&secret_bindings()),
            ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
            &RetainedRealizationFiles::default(),
            Some(delivered),
        )
        .unwrap();
        assert!(handles.is_empty());
        assert_eq!(
            environment.get("PLAIN").map(String::as_str),
            Some("visible")
        );
        assert!(!environment.contains_key("API_KEY"));
        assert_eq!(secrets["API_KEY"].as_str(), "token-value");
    }

    #[test]
    fn delivered_secret_resolution_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let resolve = |encoded: &str, delivered: Option<DeliveredSessionSecrets>| {
            resolve_session_process_environment_with_delivery(
                root.path(),
                root.path(),
                "[]",
                Some(encoded),
                ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
                &RetainedRealizationFiles::default(),
                delivered,
            )
            .unwrap_err()
            .to_string()
        };
        let delivered = |names: &[&str]| -> DeliveredSessionSecrets {
            names
                .iter()
                .map(|name| ((*name).to_owned(), Zeroizing::new("value-text".to_owned())))
                .collect()
        };
        // Bindings name a secret and no descriptor arrived.
        let error = resolve(&secret_bindings(), None);
        assert!(error.contains("no session secret descriptor"), "{error}");
        // A descriptor arrived and no binding names a secret.
        let plain = descriptor_environment_fixture(json!({
            "PLAIN": {"kind": "literal", "value": "visible"}
        }));
        let error = resolve(&plain, Some(delivered(&["API_KEY"])));
        assert!(error.contains("no process environment names"), "{error}");
        // The descriptor misses a named secret, or carries an unnamed one.
        for names in [&["OTHER"][..], &["API_KEY", "OTHER"][..], &[][..]] {
            let error = resolve(&secret_bindings(), Some(delivered(names)));
            assert!(error.contains("names differ"), "{error}");
            assert!(!error.contains("value-text"), "{error}");
        }
        // No environment at all, with a descriptor present.
        assert!(
            resolve_session_process_environment_with_delivery(
                root.path(),
                root.path(),
                "[]",
                None,
                ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
                &RetainedRealizationFiles::default(),
                Some(delivered(&["API_KEY"])),
            )
            .is_err()
        );
    }

    #[test]
    fn secret_descriptor_is_consumed_from_the_environment_and_read_once() {
        const SLOT: &str = "RYEOS_TEST_SESSION_SECRET_FD_SLOT";
        let sealed = lillux::sealed_secret_descriptor::seal_secret_payload(&secret_payload(
            json!({"API_KEY": "token-value"}),
        ))
        .unwrap();
        // The reader adopts and closes its own descriptor, so hand it a
        // duplicate and keep the original owner intact.
        let original = sealed.inherited_descriptor().unwrap() as i32;
        let duplicate = unsafe { libc::fcntl(original, libc::F_DUPFD_CLOEXEC, 3) };
        assert!(duplicate >= 3);
        // SAFETY: this test is the only user of the slot name.
        unsafe { std::env::set_var(SLOT, duplicate.to_string()) };
        // SAFETY: the duplicate is uniquely owned and adopted exactly once.
        let secrets = unsafe { read_delivered_session_secrets(SLOT) }
            .unwrap()
            .unwrap();
        assert_eq!(secrets["API_KEY"].as_str(), "token-value");
        assert!(std::env::var_os(SLOT).is_none());
        // An absent slot delivers nothing.
        assert!(
            unsafe { read_delivered_session_secrets(SLOT) }
                .unwrap()
                .is_none()
        );
        drop(sealed);
    }

    #[test]
    fn workload_launch_does_not_inherit_the_secret_descriptor() {
        let sealed =
            lillux::sealed_secret_descriptor::seal_secret_payload(b"secret-bytes").unwrap();
        let number = sealed.inherited_descriptor().unwrap();
        let probe = |present: bool, inherited: Vec<lillux::InheritedDescriptorAuthority>| {
            let check = if present { "" } else { "! " };
            let mut process =
                lillux::SubordinateProcess::spawn(lillux::SubordinateProcessRequest {
                    cmd: "/bin/sh".to_owned(),
                    argv0: None,
                    args: vec![
                        "-c".to_owned(),
                        format!("test {check}-e /proc/self/fd/{number}"),
                    ],
                    cwd: "/".to_owned(),
                    envs: Vec::new(),
                    limits: None,
                    inherited_fds: inherited,
                })
                .unwrap();
            process
                .wait_exact_child_until(MonotonicDeadline::after(Duration::from_secs(10)))
                .unwrap()
                .expect("probe exits")
                .success
        };
        // The launch the bridge performs for its workload retains only the
        // pinned executable authorities, never the secret descriptor.
        assert!(probe(false, Vec::new()));
        // Control: an explicitly retained descriptor is visible to the child,
        // so the absence above is the close-on-exec protection and not a
        // property of the probe.
        assert!(probe(true, vec![sealed.clone()]));
    }

    fn bridge_turn_id() -> Value {
        json!({
            "op":"pointer",
            "pointer":ryeos_engine::structured_session_profile::BRIDGE_TURN_ID_POINTER,
            "max_string_bytes":256
        })
    }

    fn turn_start_edge() -> Value {
        json!({"when":[],"value":{"op":"object","fields":{
            "kind":{"op":"literal","value":"state"},
            "expected":{"op":"literal","value":"idle"},
            "next":{"op":"literal","value":"turn_running"},
            "turn_id":bridge_turn_id()
        }}})
    }

    fn turn_end_edge() -> Value {
        json!({"when":[],"value":{"op":"object","fields":{
            "kind":{"op":"literal","value":"state"},
            "expected":{"op":"literal","value":"turn_running"},
            "next":{"op":"literal","value":"idle"},
            "completed_turn_id":bridge_turn_id()
        }}})
    }

    fn turn_notification(method: &str, upstream: &str, observations: Value) -> Value {
        json!({
            "method":method,
            "schema":"any.json",
            "event_type":method.replace('/', "."),
            "durable":true,
            "payload":{"op":"object","fields":{
                "turn_id":bridge_turn_id(),
                "upstream_turn_id":{"op":"pointer","pointer":upstream,"max_string_bytes":256}
            }},
            "observations":observations,
            "ceremony_clear":false
        })
    }

    fn update_notification(kind: Value, event_type: &str) -> Value {
        json!({
            "method":"session/update",
            "when":[{"pointer":"/message/params/update/kind","equals":kind}],
            "schema":"any.json",
            "event_type":event_type,
            "durable":true,
            "payload":{"op":"object","fields":{
                "kind":{"op":"pointer","pointer":"/message/params/update/kind"}
            }},
            "observations":[],
            "ceremony_clear":false
        })
    }

    /// A stdio profile with one turn-starting route, the recovery pair, and
    /// turn-scoped notifications whose worker reports its own turn id the way
    /// Codex does. `session/update` has two rules told apart by the update's
    /// kind, and `session/noise` is ignored.
    fn turn_profile_value(script: &str) -> Value {
        let route = |id: &str, method: &str| {
            json!({
                "id":id,
                "method":method,
                "effect_class":"session_mutation",
                "request_schema":"any.json",
                "response_schema":"any.json",
                "fixed_params":{},
                "workspace_fields":[],
                "forbidden_non_null_fields":[],
                "forbidden_fields":[],
                "response_predicates":[],
                "observations":[],
                "result_retention":"ephemeral",
                "ceremony":null,
                "session_binding":null
            })
        };
        let mut turn_start = route("turn.start", "turn/start");
        turn_start["turn_start"] = json!(true);
        turn_start["observations"] = json!([turn_start_edge()]);
        let mut interrupt = route("turn.interrupt", "turn/interrupt");
        interrupt["current_turn"] =
            json!({"request_field":"turnId","send":"/bridge/upstream_turn_id"});
        let mut resume = route("session.resume", "thread/resume");
        resume["audience"] = json!("runtime");
        resume["session_binding"] = json!({
            "action":"bind_expected","request_field":"threadId","response_pointer":"/result/thread/id"
        });
        let mut read = route("session.read", "thread/read");
        read["audience"] = json!("runtime");
        read["effect_class"] = json!("pure_read");
        read["session_binding"] =
            json!({"action":"require","request_field":"threadId","response_pointer":null});
        let mut completed = turn_notification(
            "turn/completed",
            "/message/params/turn/id",
            json!([turn_end_edge()]),
        );
        completed["result"] = json!(true);
        json!({
            "schema_version":ryeos_engine::structured_session_profile::STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION,
            "transport":"stdio_jsonrpc",
            "http_sse":null,
            "configuration_authority":"immutable_argv",
            "workload_realization_id":"test-realization",
            "workload_executable":"sh",
            "workload_args":["-c",script],
            "workload_home_env":"TEST_WORKLOAD_HOME",
            "required_process_environment":[],
            "workload_client":null,
            "baseline_config":"baseline.conf",
            "baseline_destination":"config.toml",
            "auxiliary_configs":[],
            "runtime_configs":[],
            "configuration_absence":{"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]},
            "external_candidate":null,
            "portable_state":null,
            "credential_subject":null,
            "initialization":[],
            "recovery":{
                "resume_route":"session.resume",
                "inspect_route":"session.read",
                "route_sets":["session"]
            },
            "route_sets":{"session":["session.read","session.resume","turn.interrupt","turn.start"]},
            "routes":[turn_start,interrupt,resume,read],
            "notifications":[
                turn_notification("turn/started", "/message/params/turn/id", json!([])),
                turn_notification("item/delta", "/message/params/turnId", json!([])),
                completed,
                update_notification(json!("chunk"), "update.chunk"),
                update_notification(json!("plan"), "update.plan")
            ],
            "ignored_notifications":[
                {"method":"session/noise","schema":"any.json"},
                {
                    "method":"session/update",
                    "schema":"any.json",
                    "when":[{"pointer":"/message/params/update/kind","equals":"heartbeat"}]
                }
            ],
            "server_requests":[]
        })
    }

    fn turn_profile(script: &str) -> StructuredSessionProfile {
        let profile: StructuredSessionProfile =
            serde_json::from_value(turn_profile_value(script)).unwrap();
        validate_structured_session_profile(&profile).unwrap();
        profile
    }

    /// A started bridge over a stand-in worker, with the channels it needs
    /// kept open for the test's lifetime.
    struct TurnFixture {
        root: tempfile::TempDir,
        lifecycle: BridgeLifecycle,
        workload: StructuredWorkload,
        events: Arc<Mutex<EventQueue>>,
        _controls: SyncSender<PendingControl>,
        _results: Receiver<WorkloadCommandResult>,
    }

    impl TurnFixture {
        fn start(profile: StructuredSessionProfile, schemas: HashMap<String, Value>) -> Self {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().join("home");
            std::fs::create_dir(&home).unwrap();
            let events = Arc::new(Mutex::new(EventQueue::default()));
            let (controls, pending_controls) = sync_channel(1);
            let (result_sender, results) = sync_channel(4);
            let mut lifecycle = BridgeLifecycle::default();
            let workload = StructuredWorkload::start(
                &mut lifecycle,
                "/bin/sh",
                root.path().to_str().unwrap(),
                home.to_str().unwrap(),
                profile,
                "session".to_owned(),
                HashSet::from([
                    RouteEffectClass::SessionMutation,
                    RouteEffectClass::PureRead,
                ]),
                schemas,
                Arc::clone(&events),
                pending_controls,
                result_sender,
                "/bin/sh",
                None,
                &BTreeMap::new(),
                Vec::new(),
            )
            .unwrap();
            Self {
                root,
                lifecycle,
                workload,
                events,
                _controls: controls,
                _results: results,
            }
        }

        fn with_script(script: &str) -> Self {
            Self::start(
                turn_profile(script),
                HashMap::from([("any.json".to_owned(), json!({"type":"object"}))]),
            )
        }

        fn start_turn(&mut self) -> Result<Value> {
            let workspace = self.root.path().to_str().unwrap().to_owned();
            self.workload
                .handle(json!({"route_id":"turn.start","payload":{}}), &workspace)
        }

        fn events(&self) -> Vec<Value> {
            self.events.lock().unwrap().events.iter().cloned().collect()
        }

        fn events_of(&self, event_type: &str) -> Vec<Value> {
            self.events()
                .into_iter()
                .filter(|event| event["event_type"] == event_type)
                .collect()
        }

        fn held_turn(&self) -> Option<String> {
            self.workload.held_turn.current().map(|turn| turn.turn_id)
        }

        fn finish(mut self) {
            assert!(
                self.lifecycle
                    .shutdown_until(MonotonicDeadline::after(BRIDGE_EXIT_GRACE))
                    .settled()
            );
        }
    }

    fn assert_minted_form(turn_id: &str) {
        let digits = turn_id.strip_prefix("turn-").expect("minted id prefix");
        assert_eq!(digits.len(), 32, "{turn_id}");
        assert!(
            digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "{turn_id}"
        );
    }

    fn refusal_class(error: &anyhow::Error) -> &'static str {
        error
            .downcast_ref::<RefusalClass>()
            .map(|class| class.code())
            .unwrap_or("untyped")
    }

    #[test]
    fn the_bridge_mints_one_turn_id_per_turn_and_refuses_a_second_turn_start() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"id":1,"result":{}}'; IFS= read -r b; printf '%s\n' '{"id":2,"result":{}}'; IFS= read -r c"#,
        );
        let first = fixture.start_turn().unwrap();
        let first_id = first["session_observations"][0]["turn_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_minted_form(&first_id);
        assert_eq!(fixture.held_turn().as_deref(), Some(first_id.as_str()));

        // A second turn start while the first runs is refused, typed, before
        // anything reaches the worker, and the held id is not replaced.
        let refused = fixture.start_turn().unwrap_err();
        assert_eq!(refusal_class(&refused), "turn_already_running");
        assert_eq!(fixture.held_turn().as_deref(), Some(first_id.as_str()));

        fixture
            .workload
            .route(json!({"method":"turn/completed","params":{"turn":{"id":"wire-one"}}}))
            .unwrap();
        let completed = fixture.events_of("turn.completed");
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0]["payload"]["turn_id"], first_id.as_str());
        assert_eq!(
            completed[0]["session_observations"][0]["completed_turn_id"],
            first_id.as_str()
        );
        assert!(fixture.held_turn().is_none());

        // The next turn gets its own, different id.
        let second = fixture.start_turn().unwrap();
        let second_id = second["session_observations"][0]["turn_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_minted_form(&second_id);
        assert_ne!(first_id, second_id);
        fixture.finish();
    }

    /// A bridge over the shipped OpenCode notification rules, with a stdio
    /// turn-starting route that observes nothing, as OpenCode's does: its wire
    /// has no turn id, and its notifications carry the edges.
    fn opencode_turn_fixture(script: &str) -> TurnFixture {
        let shipped: Value = serde_json::from_str(include_str!(
            "../../../../bundles/opencode/.ryeos/workers/opencode/lib/hosted/structured-session.profile.json"
        ))
        .unwrap();
        let mut profile = turn_profile_value(script);
        profile["routes"][0]["observations"] = json!([]);
        let mut schemas = HashMap::from([("any.json".to_owned(), json!({"type":"object"}))]);
        let mut notifications = Vec::new();
        for rule in shipped["notifications"].as_array().unwrap() {
            if matches!(
                rule["method"].as_str(),
                Some("session.next.prompted" | "session.idle" | "session.error")
            ) {
                schemas.insert(
                    rule["schema"].as_str().unwrap().to_owned(),
                    json!({"type":"object"}),
                );
                notifications.push(rule.clone());
            }
        }
        assert_eq!(notifications.len(), 3);
        profile["notifications"] = Value::Array(notifications);
        profile["ignored_notifications"] = json!([]);
        let profile: StructuredSessionProfile = serde_json::from_value(profile).unwrap();
        validate_structured_session_profile(&profile).unwrap();
        let mut fixture = TurnFixture::start(profile, schemas);
        fixture.workload.bound_session_id = Some("ses_one".to_owned());
        fixture
    }

    #[test]
    fn an_opencode_turn_carries_the_minted_id_on_both_edges() {
        let mut fixture = opencode_turn_fixture(
            r#"IFS= read -r a; printf '%s\n' '{"id":1,"result":{}}'; IFS= read -r b; printf '%s\n' '{"id":2,"result":{}}'; IFS= read -r c"#,
        );
        let idle = json!({"method":"session.idle","params":{"sessionID":"ses_one"}});
        let prompted = json!({
            "method":"session.next.prompted",
            "params":{"sessionID":"ses_one","messageID":"m1"}
        });

        // An idle report before the prompt starts ends the unstarted turn,
        // typed, with its minted id and no edge the daemon never saw start.
        fixture.start_turn().unwrap();
        let abandoned = fixture
            .held_turn()
            .expect("the admitted prompt minted a turn");
        assert_minted_form(&abandoned);
        fixture.workload.route(idle.clone()).unwrap();
        assert!(fixture.held_turn().is_none());
        let failed = fixture.events_of("turn.failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0]["payload"],
            json!({"turn_id":abandoned,"upstream_turn_id":null,"code":"turn_ended_before_start"})
        );
        assert_eq!(failed[0]["session_observations"], json!([]));

        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        assert_ne!(minted, abandoned);
        fixture.workload.route(prompted.clone()).unwrap();
        // A repeated prompt report inside the running turn starts nothing.
        fixture.workload.route(prompted).unwrap();
        fixture.workload.route(idle.clone()).unwrap();
        // Idle again, with no turn: no edge and no id.
        fixture.workload.route(idle).unwrap();

        let started = fixture.events_of("session.next.prompted");
        assert_eq!(started.len(), 2);
        assert_eq!(started[0]["payload"]["turn_id"], minted.as_str());
        assert_eq!(
            started[0]["session_observations"],
            json!([{"kind":"state","expected":"idle","next":"turn_running","turn_id":minted}])
        );
        assert_eq!(started[1]["session_observations"], json!([]));
        let idles = fixture.events_of("session.idle");
        assert_eq!(idles.len(), 3);
        assert_eq!(idles[0]["payload"]["turn_id"], abandoned.as_str());
        assert_eq!(idles[0]["session_observations"], json!([]));
        assert_eq!(idles[1]["payload"]["turn_id"], minted.as_str());
        assert_eq!(
            idles[1]["session_observations"],
            json!([{"kind":"state","expected":"turn_running","next":"idle","completed_turn_id":minted}])
        );
        assert_eq!(idles[2]["payload"]["turn_id"], Value::Null);
        assert_eq!(idles[2]["session_observations"], json!([]));
        assert_eq!(fixture.events_of("turn.failed").len(), 1);
        assert!(fixture.held_turn().is_none());
        fixture.finish();
    }

    #[test]
    fn an_opencode_error_before_the_prompt_ends_the_turn_typed() {
        let mut fixture = opencode_turn_fixture(
            r#"IFS= read -r a; printf '%s\n' '{"id":1,"result":{}}'; IFS= read -r b"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        let error = json!({"method":"session.error","params":{}});
        fixture.workload.route(error.clone()).unwrap();
        let reported = fixture.events_of("session.error");
        assert_eq!(reported[0]["payload"]["turn_id"], minted.as_str());
        assert_eq!(reported[0]["session_observations"], json!([]));
        let failed = fixture.events_of("turn.failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":null,"code":"turn_ended_before_start"})
        );
        assert!(fixture.held_turn().is_none());
        // With no turn held, a later error ends nothing.
        fixture.workload.route(error).unwrap();
        assert_eq!(
            fixture.events_of("session.error")[1]["payload"]["turn_id"],
            Value::Null
        );
        assert_eq!(fixture.events_of("turn.failed").len(), 1);
        fixture.finish();
    }

    #[test]
    fn codex_records_its_own_turn_id_as_upstream_turn_id_beside_the_minted_one() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"method":"turn/started","params":{"turn":{"id":"wire-turn-1"}}}' '{"id":1,"result":{"turn":{"id":"wire-turn-1"}}}'; IFS= read -r b"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        let started = fixture.events_of("turn.started");
        assert_eq!(
            started[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":"wire-turn-1"})
        );
        fixture
            .workload
            .route(json!({"method":"item/delta","params":{"turnId":"wire-turn-1"}}))
            .unwrap();
        assert_eq!(
            fixture.events_of("item.delta")[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":"wire-turn-1"})
        );
        // The worker's own id must not change within the turn.
        let refused = fixture
            .workload
            .route(json!({"method":"item/delta","params":{"turnId":"wire-turn-2"}}))
            .unwrap_err();
        assert_eq!(refusal_class(&refused), "upstream_turn_id_changed");
        let failed = fixture.events_of("turn.failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":"wire-turn-1","code":"upstream_turn_id_changed"})
        );
        assert!(fixture.held_turn().is_none());
        fixture.finish();
    }

    #[test]
    fn a_notification_rule_is_selected_by_its_discriminator() {
        let mut fixture = TurnFixture::with_script("IFS= read -r a");
        for kind in ["chunk", "plan", "chunk"] {
            fixture
                .workload
                .route(json!({"method":"session/update","params":{"update":{"kind":kind}}}))
                .unwrap();
        }
        let selected: Vec<_> = fixture
            .events()
            .iter()
            .map(|event| {
                (
                    event["event_type"].as_str().unwrap().to_owned(),
                    event["payload"]["kind"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            selected,
            [
                ("update.chunk".to_owned(), "chunk".to_owned()),
                ("update.plan".to_owned(), "plan".to_owned()),
                ("update.chunk".to_owned(), "chunk".to_owned()),
            ]
        );
        // Rules the loader would refuse as overlapping are refused here too:
        // the selector never picks one of two that both hold.
        let overlapping: Vec<NotificationRule> = vec![
            serde_json::from_value(update_notification(json!("chunk"), "first")).unwrap(),
            serde_json::from_value(update_notification(json!("chunk"), "second")).unwrap(),
        ];
        let context = template_context(
            json!({"method":"session/update","params":{"update":{"kind":"chunk"}}}),
            idle_bridge_root(),
        );
        let error = select_notification(&overlapping, &[], "session/update", &context)
            .err()
            .expect("two holding rules are refused");
        assert_eq!(refusal_class(&error), "ambiguous_notification");
        fixture.finish();
    }

    #[test]
    fn a_profile_with_two_rules_that_can_both_hold_is_refused() {
        let with = |extra: Vec<Value>| {
            let mut profile = turn_profile_value("true");
            profile["notifications"]
                .as_array_mut()
                .unwrap()
                .extend(extra);
            let profile: StructuredSessionProfile = serde_json::from_value(profile).unwrap();
            validate_structured_session_profile(&profile).map_err(|error| format!("{error:#}"))
        };
        with(Vec::new()).unwrap();
        // Values compare as canonical JSON: the string "1" and the number 1
        // are different values, so these two rules cannot both hold.
        with(vec![
            update_notification(json!("1"), "update.text_one"),
            update_notification(json!(1), "update.number_one"),
        ])
        .unwrap();
        // A rule with no discriminator beside other rules for its method.
        let mut bare = update_notification(json!("chunk"), "update.any");
        bare.as_object_mut().unwrap().remove("when");
        assert!(with(vec![bare]).unwrap_err().contains("can both hold"));
        // The same value again.
        assert!(
            with(vec![update_notification(
                json!("plan"),
                "update.plan_again"
            )])
            .unwrap_err()
            .contains("can both hold")
        );
        // A different pointer shares nothing with the other rules.
        let mut elsewhere = update_notification(json!("chunk"), "update.elsewhere");
        elsewhere["when"][0]["pointer"] = json!("/message/params/update/other");
        assert!(with(vec![elsewhere]).unwrap_err().contains("can both hold"));
        // An ignored entry that selects a value a rule maps can hold with it.
        let with_ignored = |when: Value| {
            let mut profile = turn_profile_value("true");
            profile["ignored_notifications"]
                .as_array_mut()
                .unwrap()
                .push(json!({"method":"session/update","schema":"any.json","when":when}));
            let profile: StructuredSessionProfile = serde_json::from_value(profile).unwrap();
            validate_structured_session_profile(&profile).map_err(|error| format!("{error:#}"))
        };
        assert!(
            with_ignored(json!([{"pointer":"/message/params/update/kind","equals":"chunk"}]))
                .unwrap_err()
                .contains("can both hold")
        );
        with_ignored(json!([{"pointer":"/message/params/update/kind","equals":"ping"}])).unwrap();
        // A discriminator reads the message only.
        let mut bridged = update_notification(json!("idle"), "update.bridged");
        bridged["method"] = json!("session/other");
        bridged["when"][0]["pointer"] = json!("/bridge/turn");
        assert!(
            with(vec![bridged])
                .unwrap_err()
                .contains("predicates over the message")
        );
    }

    #[test]
    fn an_unmapped_discriminator_value_is_refused_unless_ignored() {
        let mut fixture = TurnFixture::with_script("IFS= read -r a");
        let refused = fixture
            .workload
            .route(json!({"method":"session/update","params":{"update":{"kind":"tool_call"}}}))
            .unwrap_err();
        assert_eq!(refusal_class(&refused), "unmapped_notification");
        assert_eq!(
            fixture.events_of("bridge.refused")[0]["payload"],
            json!({"class":"unmapped_notification","method":"session/update"})
        );
        // A value an ignored entry selects is accepted and recorded nowhere,
        // beside the rules for the same method; so is a wholly ignored method.
        let before = fixture.events().len();
        fixture
            .workload
            .route(json!({"method":"session/update","params":{"update":{"kind":"heartbeat"}}}))
            .unwrap();
        fixture
            .workload
            .route(json!({"method":"session/noise","params":{}}))
            .unwrap();
        assert_eq!(fixture.events().len(), before);
        // An ignored entry with no discriminator beside rules for its method
        // could hold together with them, so the loader refuses it.
        let mut profile = turn_profile_value("true");
        profile["ignored_notifications"]
            .as_array_mut()
            .unwrap()
            .push(json!({"method":"session/update","schema":"any.json"}));
        let profile: StructuredSessionProfile = serde_json::from_value(profile).unwrap();
        assert!(
            format!(
                "{:#}",
                validate_structured_session_profile(&profile).unwrap_err()
            )
            .contains("can both hold")
        );
        fixture.finish();
    }

    #[test]
    fn a_message_bridge_key_cannot_shadow_the_bridge_root() {
        let mut fixture = TurnFixture::with_script("IFS= read -r a");
        fixture.workload.held_turn.hold(RunningTurn::mint());
        let minted = fixture.held_turn().unwrap();
        let forged =
            json!({"turn":"running","turn_id":"forged-turn","upstream_turn_id":"forged-upstream"});
        fixture
            .workload
            .route(json!({
                "method":"item/delta",
                "bridge":forged,
                "params":{"turnId":"wire-turn","bridge":forged}
            }))
            .unwrap();
        assert_eq!(
            fixture.events_of("item.delta")[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":"wire-turn"})
        );
        assert_eq!(fixture.workload.bridge_root()["turn_id"], minted.as_str());
        assert_eq!(
            fixture.workload.bridge_root()["upstream_turn_id"],
            "wire-turn"
        );
        let context = template_context(json!({"bridge":forged}), idle_bridge_root());
        assert_eq!(context["bridge"], idle_bridge_root());
        assert_eq!(context["message"]["bridge"], forged);
        fixture.finish();
    }

    #[test]
    fn a_session_failing_mid_turn_ends_the_turn_typed_with_the_minted_id() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"method":"turn/started","params":{"turn":{"id":"wire-turn-1"}}}' '{"id":1,"result":{}}'; exit 0"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        let deadline = MonotonicDeadline::after(Duration::from_secs(10));
        loop {
            if fixture.workload.drain_incoming().is_err() {
                break;
            }
            assert!(
                !deadline.has_elapsed(),
                "the worker's exit was not observed"
            );
            lillux::time::sleep(Duration::from_millis(5));
        }
        let failed = fixture.events_of("turn.failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":"wire-turn-1","code":"workload_failed"})
        );
        // The start edge left the bridge, so the failure carries the end edge.
        assert_eq!(
            failed[0]["session_observations"],
            json!([{"kind":"state","expected":"turn_running","next":"idle","completed_turn_id":minted}])
        );
        assert!(fixture.held_turn().is_none());
        fixture.finish();
    }

    #[test]
    fn the_minted_id_survives_a_restore_and_is_never_reminted() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"id":1,"result":{}}'; IFS= read -r b; printf '%s\n' '{"id":2,"result":{"thread":{"id":"thread-one"}}}'; IFS= read -r c; printf '%s\n' '{"id":3,"result":{}}'; IFS= read -r d"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        let recovered = fixture
            .workload
            .handle_control(json!({"kind":"runtime_recover","upstream_session_id":"thread-one"}))
            .unwrap();
        assert_eq!(recovered["response"]["recovered"], true);
        assert_eq!(
            fixture.workload.bound_session_id.as_deref(),
            Some("thread-one")
        );
        // The reconnect kept the turn and its id.
        assert_eq!(fixture.held_turn().as_deref(), Some(minted.as_str()));
        // A turn start after the restore does not mint a second id for it.
        let refused = fixture.start_turn().unwrap_err();
        assert_eq!(refusal_class(&refused), "turn_already_running");
        assert_eq!(fixture.held_turn().as_deref(), Some(minted.as_str()));
        fixture
            .workload
            .route(json!({"method":"turn/completed","params":{"turn":{"id":"wire-one"}}}))
            .unwrap();
        assert_eq!(
            fixture.events_of("turn.completed")[0]["payload"]["turn_id"],
            minted.as_str()
        );
        fixture.finish();
    }

    #[test]
    fn every_shipped_profile_loads_under_the_turn_and_discriminator_grammar() {
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut loaded = Vec::new();
        for bundle in std::fs::read_dir(&bundles).unwrap() {
            let Ok(workers) = std::fs::read_dir(bundle.unwrap().path().join(".ryeos/workers"))
            else {
                continue;
            };
            for worker in workers {
                let Ok(profiles) = std::fs::read_dir(worker.unwrap().path().join("lib/hosted"))
                else {
                    continue;
                };
                for entry in profiles {
                    let path = entry.unwrap().path();
                    if !path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".profile.json"))
                    {
                        continue;
                    }
                    let profile: StructuredSessionProfile =
                        serde_json::from_slice(&std::fs::read(&path).unwrap())
                            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                    validate_structured_session_profile(&profile)
                        .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
                    // Every shipped worker starts its turns through the bridge.
                    assert!(
                        profile.routes.iter().any(|route| route.turn_start),
                        "{}",
                        path.display()
                    );
                    loaded.push(path);
                }
            }
        }
        assert!(loaded.len() >= 5, "only {loaded:?} loaded");
    }

    #[test]
    fn an_interrupt_sends_the_workers_own_turn_id_and_refuses_a_stale_minted_id() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"method":"turn/started","params":{"turn":{"id":"wire-turn-1"}}}' '{"id":1,"result":{}}'; IFS= read -r b; case "$b" in *'"turnId":"wire-turn-1"'*) printf '%s\n' '{"id":2,"result":{"sent":"worker-id"}}';; *) printf '%s\n' '{"id":2,"result":{"sent":"other"}}';; esac; IFS= read -r c"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        let workspace = fixture.root.path().to_str().unwrap().to_owned();
        let interrupt =
            |turn_id: &str| json!({"route_id":"turn.interrupt","payload":{"turnId":turn_id}});
        // A minted id that is not the held turn's is refused before anything
        // reaches the worker, and so is the worker's own id.
        for stale in [mint_turn_id(), "wire-turn-1".to_owned()] {
            let refused = fixture
                .workload
                .handle(interrupt(&stale), &workspace)
                .unwrap_err();
            assert_eq!(refusal_class(&refused), "turn_id_not_current");
        }
        // The current minted id is checked and replaced by the worker's own.
        let sent = fixture
            .workload
            .handle(interrupt(&minted), &workspace)
            .unwrap();
        assert_eq!(sent["response"]["result"]["sent"], "worker-id");
        assert_eq!(fixture.held_turn().as_deref(), Some(minted.as_str()));
        fixture.finish();
    }

    #[test]
    fn a_cancel_mid_turn_ends_the_turn_typed() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"id":1,"result":{}}'; IFS= read -r b"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        let held = fixture.workload.held_turn.clone();
        let events = Arc::clone(&fixture.events);
        {
            // The cancelled command still holds the workload when the control
            // loop ends its turn, so ending the turn must not need it.
            let busy = Mutex::new(&mut fixture.workload);
            let _command = busy.lock().unwrap();
            end_held_turn(&held, &events, TURN_CANCELLED);
        }
        let failed = fixture.events_of("turn.failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":null,"code":"turn_cancelled"})
        );
        assert_eq!(
            failed[0]["session_observations"],
            json!([{"kind":"state","expected":"turn_running","next":"idle","completed_turn_id":minted}])
        );
        assert!(fixture.held_turn().is_none());
        fixture.finish();
    }

    #[test]
    fn a_reader_disconnect_mid_turn_ends_the_turn_typed() {
        let mut fixture = TurnFixture::with_script(
            r#"IFS= read -r a; printf '%s\n' '{"id":1,"result":{}}'; IFS= read -r b"#,
        );
        fixture.start_turn().unwrap();
        let minted = fixture.held_turn().unwrap();
        // The session's one exit after its RyeOS reader disconnected.
        let disconnected: Result<()> = Err(anyhow!("RyeOS session reader disconnected"));
        close_session_turn(&fixture.workload.held_turn, &fixture.events, &disconnected);
        assert!(fixture.held_turn().is_none());
        let failed = fixture.events_of("turn.failed");
        assert_eq!(
            failed[0]["payload"],
            json!({"turn_id":minted,"upstream_turn_id":null,"code":"session_failed"})
        );
        assert_eq!(
            failed[0]["session_observations"][0]["completed_turn_id"],
            minted.as_str()
        );
        // A session ended by a typed refusal ends its turn with that class.
        fixture.workload.held_turn.hold(RunningTurn::mint());
        let refused: Result<()> = Err(anyhow::Error::new(RefusalClass::SchemaViolation));
        close_session_turn(&fixture.workload.held_turn, &fixture.events, &refused);
        assert_eq!(
            fixture.events_of("turn.failed")[1]["payload"]["code"],
            "schema_violation"
        );
        assert!(fixture.held_turn().is_none());
        // A session that closes cleanly while a turn is held ends it typed too.
        fixture.workload.held_turn.hold(RunningTurn::mint());
        close_session_turn(&fixture.workload.held_turn, &fixture.events, &Ok(()));
        assert_eq!(
            fixture.events_of("turn.failed")[2]["payload"]["code"],
            "session_closed_mid_turn"
        );
        assert!(fixture.held_turn().is_none());
        // With no turn held, the exit emits nothing.
        close_session_turn(&fixture.workload.held_turn, &fixture.events, &Ok(()));
        assert_eq!(fixture.events_of("turn.failed").len(), 3);
        fixture.finish();
    }

    /// The approval method of the pause fixture.
    const PAUSE_METHOD: &str = "item/approve";

    /// The turn profile with one acceptable server-request rule that pauses
    /// at expiry, excluding the JSON-RPC id and the per-turn item, turn and
    /// timestamp fields from its re-request match. Its stand-in worker answers
    /// every route call in order and logs every line it is sent to `wire`.
    fn pause_profile(wire: &std::path::Path) -> StructuredSessionProfile {
        let script = format!(
            r#"n=0; while IFS= read -r line; do printf '%s\n' "$line" >> '{}'; case "$line" in *'"method"'*) n=$((n+1)); printf '{{"id":%d,"result":{{}}}}\n' "$n";; esac; done"#,
            wire.display()
        );
        let mut profile = turn_profile_value(&script);
        let reply = |decision: &str| {
            json!({
                "reply":{"op":"literal","value":{"decision":decision}},
                "worker_option_label":decision,
                "worker_option_scope":"once"
            })
        };
        profile["server_requests"] = json!([{
            "method":PAUSE_METHOD,
            "schema":"any.json",
            "operation_class":"command_execution",
            "correlation":{
                "upstream_session_pointer":"/message/params/threadId",
                "operation_pointer":"/bridge/turn_id"
            },
            "responses":{
                "accept":reply("accept"),
                "decline":reply("decline"),
                "expire":reply("decline")
            },
            "deny_only":false,
            "permission_delta_fields":[],
            "required_review_fields":["/message/params/command"],
            "on_expiry":"pause",
            "pause_lifetime_seconds":3600,
            "match_exclude_pointers":["/id","/params/itemId","/params/startedAtMs","/params/turnId"],
            "display":{"op":"literal","value":{}}
        }]);
        profile["routes"][0]["ryeos_input"] = json!({
            "pointer":"/ryeosDecision",
            "template":{"op":"pointer","pointer":"/ryeos/decision","max_string_bytes":256}
        });
        let profile: StructuredSessionProfile = serde_json::from_value(profile).unwrap();
        validate_structured_session_profile(&profile).unwrap();
        profile
    }

    /// A bridge over the pause profile, bound to `thread-one`, and the file
    /// its worker logs every line it is sent to.
    struct PauseFixture {
        turns: TurnFixture,
        wire: std::path::PathBuf,
        _wire_root: tempfile::TempDir,
    }

    impl PauseFixture {
        fn start() -> Self {
            let wire_root = tempfile::tempdir().unwrap();
            let wire = wire_root.path().join("wire");
            let mut turns = TurnFixture::start(
                pause_profile(&wire),
                HashMap::from([("any.json".to_owned(), json!({"type":"object"}))]),
            );
            turns.workload.bound_session_id = Some("thread-one".to_owned());
            Self {
                turns,
                wire,
                _wire_root: wire_root,
            }
        }

        fn request(id: &str, turn: &str, item: &str, command: &str) -> Value {
            json!({
                "id":id,
                "method":PAUSE_METHOD,
                "params":{
                    "threadId":"thread-one",
                    "turnId":turn,
                    "itemId":item,
                    "startedAtMs":id.len(),
                    "command":command
                }
            })
        }

        /// Ask, then let the request expire undecided.
        fn ask_and_pause(&mut self, request: Value) {
            self.turns.workload.route(request).unwrap();
            for pending in self.turns.workload.server_requests.values_mut() {
                pending.expires_at = MonotonicDeadline::after(Duration::ZERO);
            }
            self.turns.workload.expire_server_requests().unwrap();
        }

        /// The worker ends the turn the pause ended for RyeOS.
        fn end_worker_turn(&mut self, wire_turn: &str) {
            self.turns
                .workload
                .route(json!({"method":"turn/completed","params":{"turn":{"id":wire_turn}}}))
                .unwrap();
        }

        /// The control arming a late accept of the paused request.
        fn arm(&mut self) -> Result<Value> {
            let paused = self.turns.events_of("approval.paused").remove(0);
            let accept_digest =
                ryeos_state::objects::canonical_value_digest(&json!({"decision":"accept"}))
                    .unwrap();
            self.turns.workload.handle_control(json!({
                "kind":"paused_accept",
                "approval_id":"approval-paused",
                "request_digest":paused["payload"]["request_digest"],
                "method":PAUSE_METHOD,
                "match_digest":paused["payload"]["match_digest"],
                "review_digest":null,
                "reply_digest":accept_digest,
                "worker_option_label":"accept",
                "decision_digest":"d".repeat(64),
            }))
        }

        /// Wait for the worker to log a line equal to `expected`.
        fn wire_carries(&self, expected: &Value) -> bool {
            let deadline = MonotonicDeadline::after(Duration::from_secs(2));
            loop {
                let carried = std::fs::read_to_string(&self.wire)
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .any(|line| &line == expected);
                if carried || deadline.has_elapsed() {
                    return carried;
                }
                lillux::time::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn a_paused_approval_sends_the_expire_reply_and_ends_the_turn_typed() {
        let mut fixture = PauseFixture::start();
        fixture.turns.start_turn().unwrap();
        let minted = fixture.turns.held_turn().unwrap();
        fixture.ask_and_pause(PauseFixture::request("req-1", "wire-1", "item-1", "ls"));

        // The worker got the `expire` reply: it never waits on RyeOS.
        assert!(fixture.wire_carries(&json!({"id":"req-1","result":{"decision":"decline"}})));
        assert!(fixture.turns.events_of("approval.expired").is_empty());
        let paused = fixture.turns.events_of("approval.paused");
        assert_eq!(paused.len(), 1);
        let payload = &paused[0]["payload"];
        let rule = fixture.turns.workload.profile.server_requests[0].clone();
        let message = PauseFixture::request("req-1", "wire-1", "item-1", "ls");
        assert_eq!(
            payload["match_digest"],
            request_match_digest(&rule, &message).unwrap()
        );
        assert_eq!(
            payload["request_digest"],
            ryeos_state::objects::canonical_value_digest(&message).unwrap()
        );
        assert_eq!(
            payload["option_set_digest"],
            FixedApprovalReplies::at_arrival(&rule, &json!({"message":{}}))
                .unwrap()
                .option_set_digest
        );
        assert_eq!(payload["review_digest"], Value::Null);
        assert_eq!(payload["pause_lifetime_seconds"], 3600);
        assert_eq!(payload["operation_id"], minted.as_str());

        // The turn ended typed under its minted id, with its end edge.
        let failed = fixture.turns.events_of("turn.failed");
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0]["payload"]["turn_id"], minted.as_str());
        assert_eq!(failed[0]["payload"]["code"], APPROVAL_PAUSED);
        assert_eq!(
            failed[0]["session_observations"][0]["completed_turn_id"],
            minted.as_str()
        );
        assert!(fixture.turns.held_turn().is_none());

        // While the worker still runs that turn no new turn starts, and its
        // events are absorbed; a request in it gets the `expire` reply and
        // is recorded nowhere.
        let refused = fixture.turns.start_turn().unwrap_err();
        assert_eq!(refusal_class(&refused), "paused_turn_still_running");
        fixture
            .turns
            .workload
            .route(PauseFixture::request("req-late", "wire-1", "item-2", "ls"))
            .unwrap();
        assert!(fixture.wire_carries(&json!({"id":"req-late","result":{"decision":"decline"}})));
        assert_eq!(fixture.turns.events_of("approval.requested").len(), 1);
        fixture.end_worker_turn("wire-1");
        assert!(fixture.turns.events_of("turn.completed").is_empty());
        assert!(fixture.turns.workload.paused_turn.is_none());
        fixture.turns.start_turn().unwrap();
        fixture.turns.finish();
    }

    #[test]
    fn the_match_digest_excludes_only_the_declared_transport_fields() {
        let wire = tempfile::tempdir().unwrap();
        let rule = pause_profile(&wire.path().join("wire"))
            .server_requests
            .remove(0);
        let original = PauseFixture::request("req-1", "wire-1", "item-1", "ls");
        let digest = |message: &Value| request_match_digest(&rule, message).unwrap();
        // Every excluded transport field may change.
        assert_eq!(
            digest(&original),
            digest(&PauseFixture::request("req-2", "wire-2", "item-9", "ls"))
        );
        // Anything else is part of the match: the body, the thread, the
        // method, and a field the rule did not list, even a new one.
        let mut changed = Vec::new();
        changed.push(PauseFixture::request(
            "req-1", "wire-1", "item-1", "rm -rf /",
        ));
        let mut other_thread = original.clone();
        other_thread["params"]["threadId"] = json!("thread-two");
        changed.push(other_thread);
        let mut other_method = original.clone();
        other_method["method"] = json!("item/other");
        changed.push(other_method);
        let mut added = original.clone();
        added["params"]["cwd"] = json!("/");
        changed.push(added);
        for message in changed {
            assert_ne!(digest(&original), digest(&message), "{message}");
        }
        // The match is over the whole request with only those fields removed.
        let mut stripped = original.clone();
        stripped.as_object_mut().unwrap().remove("id");
        for field in ["itemId", "startedAtMs", "turnId"] {
            stripped["params"].as_object_mut().unwrap().remove(field);
        }
        assert_eq!(
            digest(&original),
            ryeos_state::objects::canonical_value_digest(&stripped).unwrap()
        );
        // Excluding the method or the whole body is never admitted.
        let admitted = |excludes: Value| {
            let profile: StructuredSessionProfile =
                serde_json::from_value(pause_profile_value_with_excludes(excludes)).unwrap();
            validate_structured_session_profile(&profile)
        };
        admitted(json!(["/id", "/params/turnId"])).unwrap();
        for refused in [
            json!(["/method"]),
            json!(["/params"]),
            json!(["/params/"]),
            json!([""]),
            json!(["/id", "/id"]),
        ] {
            assert!(admitted(refused.clone()).is_err(), "{refused}");
        }
    }

    /// The pause profile's value with its rule's exclude list replaced.
    fn pause_profile_value_with_excludes(excludes: Value) -> Value {
        let mut value = turn_profile_value("true");
        let mut rule = json!({
            "method":PAUSE_METHOD,
            "schema":"any.json",
            "operation_class":"command_execution",
            "correlation":{
                "upstream_session_pointer":"/message/params/threadId",
                "operation_pointer":"/bridge/turn_id"
            },
            "responses":{
                "accept":{"reply":{"op":"literal","value":{}},"worker_option_label":"accept","worker_option_scope":"once"},
                "decline":{"reply":{"op":"literal","value":{}},"worker_option_label":"decline","worker_option_scope":"once"},
                "expire":{"reply":{"op":"literal","value":{}},"worker_option_label":"decline","worker_option_scope":"once"}
            },
            "deny_only":false,
            "permission_delta_fields":[],
            "on_expiry":"pause",
            "pause_lifetime_seconds":3600,
            "display":{"op":"literal","value":{}}
        });
        rule["match_exclude_pointers"] = excludes;
        value["server_requests"] = json!([rule]);
        value
    }

    #[test]
    fn only_the_id_changed_is_delivered() {
        let mut fixture = PauseFixture::start();
        fixture.turns.start_turn().unwrap();
        fixture.ask_and_pause(PauseFixture::request("req-1", "wire-1", "item-1", "ls"));
        fixture.end_worker_turn("wire-1");
        assert_eq!(fixture.arm().unwrap(), json!({"armed":true}));
        // Arming twice is refused: one accept, once.
        let refused = fixture.arm().unwrap_err();
        assert_eq!(refusal_class(&refused), "paused_accept_not_armable");

        fixture.turns.start_turn().unwrap();
        let restored_turn = fixture.turns.held_turn().unwrap();
        // The first turn carried the decision as RyeOS's typed fact, placed
        // where the profile says.
        let fact = json!({
            "kind":"ryeos.approval_decision",
            "approval_id":"approval-paused",
            "request_digest":ryeos_state::objects::canonical_value_digest(
                &PauseFixture::request("req-1", "wire-1", "item-1", "ls"),
            )
            .unwrap(),
            "decision":"accept",
            "worker_option_label":"accept",
        });
        assert!(fixture.wire_carries(&json!({
            "id":2,
            "method":"turn/start",
            "params":{"ryeosDecision":fact}
        })));
        // The worker asks again: a new id, a new turn and item, same body.
        fixture
            .turns
            .workload
            .route(PauseFixture::request("req-2", "wire-2", "item-7", "ls"))
            .unwrap();
        assert!(fixture.wire_carries(&json!({"id":"req-2","result":{"decision":"accept"}})));
        assert!(fixture.turns.workload.server_requests.is_empty());
        assert_eq!(fixture.turns.events_of("approval.requested").len(), 1);
        let delivered = fixture.turns.events_of("approval.paused_accept_delivered");
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0]["payload"]["approval_id"], "approval-paused");
        assert_eq!(delivered[0]["payload"]["decision_digest"], "d".repeat(64));
        assert_eq!(delivered[0]["payload"]["turn_id"], restored_turn.as_str());
        assert!(fixture.turns.workload.paused_accept.is_none());
        fixture.turns.finish();
    }

    #[test]
    fn one_body_field_changed_is_a_new_approval() {
        let mut fixture = PauseFixture::start();
        fixture.turns.start_turn().unwrap();
        fixture.ask_and_pause(PauseFixture::request("req-1", "wire-1", "item-1", "ls"));
        fixture.end_worker_turn("wire-1");
        fixture.arm().unwrap();
        fixture.turns.start_turn().unwrap();
        fixture
            .turns
            .workload
            .route(PauseFixture::request("req-2", "wire-2", "item-1", "ls -a"))
            .unwrap();
        let requested = fixture.turns.events_of("approval.requested");
        assert_eq!(requested.len(), 2);
        assert_eq!(requested[1]["payload"]["request_id"], "req-2");
        assert!(
            fixture
                .turns
                .events_of("approval.paused_accept_delivered")
                .is_empty()
        );
        assert!(
            fixture
                .turns
                .workload
                .server_requests
                .contains_key(&canonical_id(&json!("req-2")).unwrap())
        );
        // The accept is still armed for an exact re-request in this turn.
        assert!(fixture.turns.workload.paused_accept.is_some());
        fixture.turns.finish();
    }

    #[test]
    fn a_second_matching_re_request_is_a_new_approval() {
        let mut fixture = PauseFixture::start();
        fixture.turns.start_turn().unwrap();
        fixture.ask_and_pause(PauseFixture::request("req-1", "wire-1", "item-1", "ls"));
        fixture.end_worker_turn("wire-1");
        fixture.arm().unwrap();
        fixture.turns.start_turn().unwrap();
        for id in ["req-2", "req-3"] {
            fixture
                .turns
                .workload
                .route(PauseFixture::request(id, "wire-2", "item-7", "ls"))
                .unwrap();
        }
        assert!(fixture.wire_carries(&json!({"id":"req-2","result":{"decision":"accept"}})));
        assert_eq!(
            fixture
                .turns
                .events_of("approval.paused_accept_delivered")
                .len(),
            1
        );
        let requested = fixture.turns.events_of("approval.requested");
        assert_eq!(requested.len(), 2);
        assert_eq!(requested[1]["payload"]["request_id"], "req-3");
        fixture.turns.finish();
    }

    #[test]
    fn a_re_ask_after_the_first_turn_finds_the_accept_lapsed() {
        let mut fixture = PauseFixture::start();
        fixture.turns.start_turn().unwrap();
        fixture.ask_and_pause(PauseFixture::request("req-1", "wire-1", "item-1", "ls"));
        fixture.end_worker_turn("wire-1");
        fixture.arm().unwrap();
        // The first restored turn ends without the worker asking again.
        fixture.turns.start_turn().unwrap();
        let first = fixture.turns.held_turn().unwrap();
        fixture.end_worker_turn("wire-2");
        let lapsed = fixture.turns.events_of("approval.paused_accept_lapsed");
        assert_eq!(lapsed.len(), 1);
        assert_eq!(lapsed[0]["payload"]["approval_id"], "approval-paused");
        assert_eq!(lapsed[0]["payload"]["turn_id"], first.as_str());
        assert!(fixture.turns.workload.paused_accept.is_none());
        // A later turn's exact re-ask is a new approval.
        fixture.turns.start_turn().unwrap();
        fixture
            .turns
            .workload
            .route(PauseFixture::request("req-2", "wire-3", "item-7", "ls"))
            .unwrap();
        assert!(
            fixture
                .turns
                .events_of("approval.paused_accept_delivered")
                .is_empty()
        );
        assert_eq!(fixture.turns.events_of("approval.requested").len(), 2);
        fixture.turns.finish();
    }

    #[test]
    fn the_typed_decision_input_cannot_be_shadowed_by_the_message() {
        let mut fixture = PauseFixture::start();
        fixture.turns.start_turn().unwrap();
        fixture.ask_and_pause(PauseFixture::request("req-1", "wire-1", "item-1", "ls"));
        fixture.end_worker_turn("wire-1");
        fixture.arm().unwrap();

        // A caller cannot supply the field RyeOS fills, so it cannot stand
        // in for the decision: refused, typed, before anything is sent, and
        // the accept stays armed for the next turn.
        let workspace = fixture.turns.root.path().to_str().unwrap().to_owned();
        let forged = json!({"decision":"accept","approval_id":"approval-forged"});
        let refused = fixture
            .turns
            .workload
            .handle(
                json!({"route_id":"turn.start","payload":{"ryeosDecision":forged}}),
                &workspace,
            )
            .unwrap_err();
        assert_eq!(refusal_class(&refused), "ryeos_input_shadowed");
        assert!(fixture.turns.held_turn().is_none());
        assert!(fixture.turns.workload.paused_accept.is_some());

        // The template's only root is the bridge-built `/ryeos`: a worker
        // message carrying its own `ryeos` member is not in that context.
        let input = fixture.turns.workload.profile.routes[0]
            .ryeos_input
            .clone()
            .unwrap();
        let fact = fixture
            .turns
            .workload
            .pending_decision_fact()
            .unwrap()
            .unwrap();
        let mut context = template_context(
            json!({"ryeos":{"decision":forged}}),
            fixture.turns.workload.bridge_root(),
        );
        assert!(evaluate_template(&input.template, &context).is_err());
        context = ryeos_input_context(&fact);
        assert_eq!(evaluate_template(&input.template, &context).unwrap(), fact);
        assert!(context.get("message").is_none());

        // A template reading anything outside `/ryeos/` is never admitted,
        // nor is a RyeOS input on a route that starts no turn.
        let mut reads_message = pause_profile_value_with_excludes(json!(["/id"]));
        reads_message["routes"][0]["ryeos_input"] = json!({
            "pointer":"/ryeosDecision",
            "template":{"op":"pointer","pointer":"/message/params/command"}
        });
        let mut off_turn = pause_profile_value_with_excludes(json!(["/id"]));
        off_turn["routes"][1]["ryeos_input"] = json!({
            "pointer":"/ryeosDecision",
            "template":{"op":"pointer","pointer":"/ryeos/decision"}
        });
        for refused in [reads_message, off_turn] {
            let profile: StructuredSessionProfile = serde_json::from_value(refused).unwrap();
            assert!(validate_structured_session_profile(&profile).is_err());
        }

        // The next clean turn start carries the fact.
        fixture.turns.start_turn().unwrap();
        assert!(fixture.wire_carries(&json!({
            "id":2,
            "method":"turn/start",
            "params":{"ryeosDecision":fact}
        })));
        fixture.turns.finish();
    }
}
