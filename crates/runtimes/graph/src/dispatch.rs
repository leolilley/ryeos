use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use ryeos_runtime::callback_client::CallbackClient;
use ryeos_runtime::envelope::{RuntimeCost, RuntimeResultStatus};

use crate::context::ExecutionContext;
use crate::model::FanoutItemStatus;
#[cfg(test)]
use ryeos_runtime::graph_result::GraphRunStatus;

const NATIVE_FAILURE_DIAGNOSTIC_CHARS: usize = 4_096;
pub(crate) const GRAPH_ACTION_OCCURRENCE_SCHEMA: &str = "ryeos.runtime_action_occurrence.v1";

/// Stable logical identity for one graph action occurrence.
///
/// A graph retry advances `step`, so a known-safe authored retry is a new
/// occurrence. Re-driving the same retained step after process loss derives
/// the same identity. Foreach members add their ordered item index; no action
/// behavior or child identity is caller-authored into this coordinate.
pub(crate) fn graph_action_operation_id(
    graph_run_id: &str,
    node: &str,
    step: u32,
    item_index: Option<usize>,
    attempt: Option<u32>,
) -> String {
    let mut identity = serde_json::json!({
        "schema": GRAPH_ACTION_OCCURRENCE_SCHEMA,
        "owner_kind": "graph",
        "graph_run_id": graph_run_id,
        "node": node,
        "step": step,
    });
    if let Some(item_index) = item_index {
        identity["item_index"] = serde_json::json!(item_index);
    }
    if let Some(attempt) = attempt {
        identity["attempt"] = serde_json::json!(attempt);
    }
    let canonical =
        lillux::canonical_json(&identity).expect("fixed graph action occurrence is canonical JSON");
    lillux::sha256_hex(canonical.as_bytes())
}

/// Outcome of dispatching a single graph action leaf, classified from
/// the daemon execute envelope BEFORE the bare result is unwrapped.
///
/// The daemon wraps tool output in an audit envelope — `{outcome_code,
/// result, error, artifacts}` for subprocess leaves, `{success, status,
/// result, outputs, warnings}` for native-runtime leaves. A *failed*
/// leaf carries `result: null` with the diagnostic in `error`/`status`,
/// so unconditionally peeling to the bare `result` would turn a failure
/// into a silent `null` success that then poisons graph state via
/// suppressed expression errors. Classification happens once, here,
/// so a failing tool surfaces as a node error with an actionable
/// diagnostic instead.
#[derive(Debug)]
pub enum ActionOutcome {
    /// Leaf succeeded; carries the unwrapped result plus optional
    /// accounting metadata parsed from the envelope.
    Success(ActionSuccess),
    /// Leaf ran but reported failure (non-zero exit, runtime
    /// `success:false`, timeout). Carries a human-readable diagnostic and
    /// any cost the child reported before failing.
    Failure(ActionFailure),
}

/// A failed leaf dispatch: the diagnostic plus any cost the child spent
/// before failing. A failed LLM directive can burn tokens and still
/// return `success:false` with a non-null `cost`, so accounting must not
/// drop it.
#[derive(Debug)]
pub struct ActionFailure {
    /// Human-readable diagnostic including exit/status and a stderr
    /// excerpt where available.
    pub diagnostic: String,
    /// Cost reported by a native child before it failed. `None` for
    /// subprocess failures and transport failures (no child cost exists).
    pub cost: Option<RuntimeCost>,
    /// Whether the same authored action is eligible for another attempt.
    /// Executed leaf failures default false; callback dispatch classification is
    /// carried by [`ActionDispatchError`] before an envelope exists.
    pub retryable: bool,
    /// The native child thread that returned this failure, when dispatch already
    /// created one. Preserved so failure paths publish the same lineage edge as
    /// successful child dispatches.
    pub child_thread_id: Option<String>,
    /// The child returned an authoritative envelope whose structure, status,
    /// or cost provenance is invalid. Such failures cannot be authored around
    /// with `on_error`, because doing so could settle after losing accounting.
    pub integrity: bool,
    pub dispatch: Option<ryeos_runtime::callback_contract::RuntimeDispatchEvidence>,
    /// The structured terminal outcome a followed worker child reported, when
    /// its settled value carries one: the whole follow value, including its
    /// `outcome_kind` and any partial `result`. `None` for every failure whose
    /// child reported no outcome classification.
    pub outcome: Option<Value>,
}

#[derive(Debug, thiserror::Error)]
#[error("{diagnostic}")]
pub struct ActionDispatchError {
    pub diagnostic: String,
    pub retryable: bool,
    /// The callback may have crossed the daemon action boundary without
    /// returning authoritative settlement. This is neither an authored retry
    /// nor a terminal leaf failure: native recovery must re-drive the exact
    /// same operation occurrence.
    pub outcome_unknown: bool,
    /// The daemon parked the run before this step: its owner's grant no
    /// longer holds what the step needs. The walker cuts a continuation at
    /// this node instead of committing it.
    pub waiting_on_capability: bool,
}

impl From<anyhow::Error> for ActionDispatchError {
    fn from(error: anyhow::Error) -> Self {
        Self {
            diagnostic: format!("{error:#}"),
            retryable: false,
            outcome_unknown: false,
            waiting_on_capability: false,
        }
    }
}

/// A successful leaf dispatch: the graph-visible result plus optional
/// cost reported by a native child runtime.
#[derive(Debug)]
pub struct ActionSuccess {
    /// Bare, envelope-unwrapped result for `${result.*}` evaluation.
    ///
    /// For a native directive return carrying declared `outputs`, this is
    /// `{result: <inner>, outputs: <outputs>}` so a graph can reach the
    /// directive's structured outputs as `${result.outputs.X}`. The inner
    /// `result` of a directive return is the synthetic sentinel
    /// `"directive_return"` — not meaningful graph data — so the outputs
    /// are the payload. A `graph:*` child keeps its complete typed
    /// `GraphResult` in the durable runtime envelope while exposing that
    /// DTO's authored `result` here. For every other leaf (subprocess, bare
    /// value, native return with no outputs) this is the bare inner result and
    /// the shape is unchanged.
    pub result: Value,
    /// Token/spend cost reported by a native child runtime (directive or
    /// sub-graph) in the envelope's `cost` field. `None` for subprocess
    /// leaves, cache hits, and bare values — cost is never invented.
    pub cost: Option<RuntimeCost>,
    /// The spawned child thread's id, when this dispatch launched a child
    /// thread: a native child (a directive or sub-graph) or an inline
    /// in-process service child, which the daemon records in this graph's
    /// chain with the graph thread as upstream. `None` for subprocess/tool
    /// leaves, unrecorded service reads, bare values, and cache hits —
    /// nothing new was spawned. The daemon records the parent's portable
    /// `child_thread_spawned` lineage event itself when it creates the child.
    pub child_thread_id: Option<String>,
    /// The durable effect record this result was replayed from, when the
    /// daemon substituted a recorded result for execution. Flows into the
    /// node receipt so replay provenance is inspectable per step.
    pub replayed_from: Option<String>,
    /// Daemon-owned dispatch provenance. Follow-resume outcomes do not pass
    /// through the unary callback boundary and therefore carry `None` here;
    /// unary, retry, and foreach actions always carry it.
    pub dispatch: Option<ryeos_runtime::callback_contract::RuntimeDispatchEvidence>,
    /// What the followed directive child's recorded tool calls show it read
    /// (`dispatch.reads`), when the daemon projected it. `None` otherwise.
    pub reads: Option<ryeos_runtime::envelope::FollowReads>,
}

impl ActionSuccess {
    /// A success with no accounting metadata — subprocess leaves, bare
    /// tool output, and cache hits. A cache hit replays a stored result
    /// and must NOT re-bill cost, so the walker rebuilds the outcome with
    /// this constructor.
    pub fn bare(result: Value) -> Self {
        Self {
            result,
            cost: None,
            child_thread_id: None,
            replayed_from: None,
            dispatch: None,
            reads: None,
        }
    }
}

fn build_action_payload(
    action: &Value,
) -> Result<ryeos_runtime::callback::ActionPayload, ActionDispatchError> {
    let item_id = action.get("item_id").and_then(Value::as_str).unwrap_or("");
    let ref_bindings = action
        .get("ref_bindings")
        .ok_or_else(|| anyhow::anyhow!("action `{item_id}` is missing required `ref_bindings`"))
        .and_then(|value| {
            serde_json::from_value::<BTreeMap<String, String>>(value.clone())
                .map_err(|error| anyhow::anyhow!("invalid `ref_bindings` for `{item_id}`: {error}"))
        })?;
    let call = match action.get("call") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value::<ryeos_runtime::callback::MethodCall>(value.clone()).map_err(
                |error| anyhow::anyhow!("invalid `call` block for `{item_id}`: {error}"),
            )?,
        ),
    };
    let launch_window = match action.get("launch_window") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value::<ryeos_runtime::callback::LaunchWindow>(value.clone())
                .map_err(|error| {
                    anyhow::anyhow!("invalid `launch_window` for `{item_id}`: {error}")
                })?,
        ),
    };
    Ok(ryeos_runtime::callback::ActionPayload {
        operation_id: action
            .get(ryeos_runtime::callback::action_keys::OPERATION_ID)
            .and_then(Value::as_str)
            .map(str::to_owned),
        item_id: item_id.to_owned(),
        ref_bindings,
        product_selections: product_selections_from_action(action)?,
        params: action.get("params").cloned().unwrap_or_else(|| json!({})),
        thread: action
            .get("thread")
            .and_then(Value::as_str)
            .unwrap_or("inline")
            .to_owned(),
        call,
        facets: action.get("facets").cloned(),
        launch_window,
    })
}

/// Parse the ordinary action product-selection contract for every Graph
/// dispatch shape. Follow is a lifecycle choice, not a second selection
/// authority, so it must use the same typed canonicalization as inline and
/// detached actions.
pub(crate) fn product_selections_from_action(
    action: &Value,
) -> anyhow::Result<ryeos_runtime::callback::ProductSelectionInputs> {
    ryeos_runtime::callback::canonicalize_product_selection_inputs(
        action
            .get("product_selections")
            .map(|value| serde_json::from_value(value.clone()).map_err(anyhow::Error::from))
            .transpose()?
            .unwrap_or_default(),
    )
}

pub(crate) fn rendered_action_digest(action: &Value) -> Result<String, ActionDispatchError> {
    Ok(ryeos_runtime::callback::dispatch_action_digest(
        &build_action_payload(action)?,
    )?)
}

#[tracing::instrument(
    name = "tool:execute",
    skip(client, action, _exec_ctx),
    fields(
        thread_id = %thread_id,
        tool_name = tracing::field::Empty,
    )
)]
pub async fn dispatch_action(
    client: &CallbackClient,
    action: &Value,
    thread_id: &str,
    _project_path: &str,
    effect_dispatch: Option<ryeos_runtime::callback::EffectDispatchRequest>,
    _exec_ctx: Option<&ExecutionContext>,
) -> Result<ActionOutcome, ActionDispatchError> {
    let action = action.clone();

    let item_id = action.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
    tracing::Span::current().record("tool_name", item_id);
    let payload = build_action_payload(&action)?;

    let request = ryeos_runtime::callback::DispatchActionRequest {
        thread_id: thread_id.to_string(),
        action: payload,
        hook_dispatch: None,
        effect_dispatch,
    };

    let response = client.dispatch_action(request).await.map_err(|error| {
        let outcome_unknown = error.runtime_action_outcome_unknown();
        ActionDispatchError {
            diagnostic: format!("dispatch failed: {error}"),
            retryable: !outcome_unknown && error.retryable(),
            outcome_unknown,
            waiting_on_capability: error.run_waiting_on_capability(),
        }
    })?;

    // The typed callback contract puts the leaf-dispatcher value in
    // `response.result`; the wrapping `thread` snapshot is for audit
    // only and never feeds into graph-walker control flow. Classify the
    // envelope BEFORE unwrapping so a failed leaf becomes a structured
    // failure rather than a silent `null`. Only success peels to the bare
    // leaf value; a leaf that still requests inline continuation
    // (`continuation_id` at its top level) is then rejected loudly.
    // A native child snapshot identifies a spawned directive/sub-graph child
    // and a recorded service envelope identifies an inline in-process child;
    // capture the id BEFORE classifying `result` so the walker can name the
    // child in its dispatch evidence. Unrecorded service envelopes carry only
    // an invocation id for a hot read and are excluded below.
    let (child_thread_id, child_thread_id_error) = callback_child_thread_identity(&response.thread);

    response
        .dispatch
        .validate()
        .map_err(|error| ActionDispatchError {
            diagnostic: format!("invalid daemon dispatch evidence: {error:#}"),
            retryable: false,
            outcome_unknown: false,
            waiting_on_capability: false,
        })?;
    let retained_effect_result = response
        .dispatch
        .retained_effect_result(&response.result)
        .map_err(|error| ActionDispatchError {
            diagnostic: format!("invalid daemon retained-result projection: {error:#}"),
            retryable: false,
            outcome_unknown: false,
            waiting_on_capability: false,
        })?;
    let daemon_dispatch = response.dispatch;
    let classified_result = match retained_effect_result {
        Some(retained) => ActionOutcome::Success(ActionSuccess {
            result: retained.result,
            cost: None,
            child_thread_id: None,
            replayed_from: retained.replayed_from,
            dispatch: None,
            reads: None,
        }),
        None => classify_callback_result(response.result, item_id, &response.thread),
    };
    match classified_result {
        ActionOutcome::Failure(mut failure) => {
            failure.dispatch = Some(daemon_dispatch);
            if let Some(error) = child_thread_id_error {
                failure
                    .diagnostic
                    .push_str(&format!("; invalid dispatched child identity: {error}"));
                failure.integrity = true;
                failure.retryable = false;
                failure.child_thread_id = None;
                return Ok(ActionOutcome::Failure(failure));
            }
            if let Some(authoritative_child_thread_id) = child_thread_id {
                if failure
                    .child_thread_id
                    .as_deref()
                    .is_some_and(|reported| reported != authoritative_child_thread_id)
                {
                    failure.diagnostic.push_str(&format!(
                        "; RuntimeFailure diagnostic thread does not match dispatched child `{authoritative_child_thread_id}`"
                    ));
                    failure.integrity = true;
                    failure.retryable = false;
                }
                failure.child_thread_id = Some(authoritative_child_thread_id);
            }
            if let Some(child_thread_id) = failure.child_thread_id.as_deref() {
                failure.diagnostic.push_str(&format!(
                    "; child_thread_id={child_thread_id}; full child diagnostic: \
                     `ryeos thread tail {child_thread_id}`"
                ));
            }
            Ok(ActionOutcome::Failure(failure))
        }
        ActionOutcome::Success(mut success) => {
            if success.replayed_from != daemon_dispatch.replayed_from {
                return Ok(ActionOutcome::Failure(ActionFailure {
                    diagnostic: "leaf replay marker contradicts daemon dispatch evidence"
                        .to_owned(),
                    cost: success.cost,
                    retryable: false,
                    child_thread_id: None,
                    integrity: true,
                    dispatch: Some(daemon_dispatch),
                    outcome: None,
                }));
            }
            success.dispatch = Some(daemon_dispatch);
            if let Some(error) = child_thread_id_error {
                return Ok(ActionOutcome::Failure(ActionFailure {
                    diagnostic: format!("invalid dispatched child identity: {error}"),
                    cost: success.cost,
                    retryable: false,
                    child_thread_id: None,
                    integrity: true,
                    dispatch: success.dispatch,
                    outcome: None,
                }));
            }
            success.child_thread_id = child_thread_id;
            // Inline continuation-chasing is retired. A dispatched child that
            // requests continuation must be launched from a `follow: true` node
            // (daemon-managed suspend/resume) — never chased synchronously here, which
            // blocked the graph on the whole child chain. A leaf still returning a
            // top-level `continuation_id` on a non-follow node is a loud authoring
            // error, not a silent block. (A native return with meaningful `outputs` is
            // wrapped to `{result, outputs}` and is terminal by contract, so its
            // `continuation_id` — which it never sets — is not the concern here;
            // subprocess and bare leaves keep `continuation_id` at the top level.)
            if success
                .result
                .get("continuation_id")
                .and_then(|v| v.as_str())
                .is_some()
            {
                return Ok(ActionOutcome::Failure(ActionFailure {
                    diagnostic: format!(
                        "action `{item_id}` returned a continuation_id on a non-follow node; \
                         inline continuation is retired — mark the node `follow: true` to run a \
                         continuing child under daemon-managed follow"
                    ),
                    cost: success.cost,
                    retryable: false,
                    child_thread_id: success.child_thread_id,
                    integrity: false,
                    dispatch: success.dispatch,
                    outcome: None,
                }));
            }
            Ok(ActionOutcome::Success(success))
        }
    }
}

/// Extract the identity of a child thread launched by one callback action.
///
/// Native child snapshots carry no `recorded` discriminator and retain the
/// strict runtime thread-id contract. In-process service envelopes carry the
/// daemon-authored `recorded` discriminator: an unrecorded service is a hot
/// read whose `svc-*` id is invocation metadata, not a thread, so it never
/// produces a lineage edge; a recorded service ran as a thread. When that
/// thread has a runtime thread id it is the inline in-process child the
/// callback pre-minted, recorded in this graph's chain with the graph thread
/// as upstream, so the daemon records the same `child_thread_spawned` edge for
/// it as for a native child. A recorded `svc-*` id is a direct invocation's own chain
/// root and is not a child of this graph.
fn callback_child_thread_identity(thread: &Value) -> (Option<String>, Option<String>) {
    match thread.get("recorded") {
        Some(Value::Bool(false)) => return (None, None),
        Some(Value::Bool(true))
            if thread
                .get("thread_id")
                .and_then(Value::as_str)
                .is_some_and(|thread_id| thread_id.starts_with("svc-")) =>
        {
            return (None, None);
        }
        Some(Value::Bool(true)) => {}
        Some(_) => {
            return (
                None,
                Some("service invocation recorded marker is not a boolean".to_string()),
            );
        }
        None => {}
    }

    let callback_child_thread_id = thread.get("thread_id").or_else(|| thread.get("id"));
    match callback_child_thread_id {
        None => (None, None),
        Some(Value::String(thread_id)) => {
            match ryeos_runtime::validate_runtime_thread_id(thread_id) {
                Ok(()) => (Some(thread_id.clone()), None),
                Err(error) => (None, Some(error)),
            }
        }
        Some(_) => (None, Some("runtime thread_id is not a string".to_string())),
    }
}

/// Classify a daemon execute envelope into success (bare unwrapped
/// result) or failure (diagnostic), peeling the audit wrapper only on
/// success.
///
/// The subprocess terminator (`ryeosd::dispatch::dispatch_subprocess`)
/// wraps tool stdout in `ExecuteResponseResult { outcome_code, result,
/// error, artifacts }`. The native-runtime terminator wraps with
/// `{ success, status, result, outputs, warnings }`. Both are daemon-
/// internal accounting; on success the graph user wants `${result.msg}`
/// to access the tool's actual JSON output, not `${result.result.msg}`.
///
/// Detection of the subprocess envelope keys ONLY off `outcome_code`
/// (always set by the terminator). `error`/`artifacts` are not used as
/// discriminators — a bare tool returning `{"result": ..., "error":
/// null}` must not be mistaken for an envelope. A bare tool that prints
/// `{"result": ...}` with no envelope markers is left alone.
///
/// `continuation_id` lives at the leaf's top level under the typed
/// callback contract, so classification MUST happen before the inline-
/// continuation guard reads it.
#[cfg(test)]
fn classify_envelope(value: Value) -> ActionOutcome {
    classify_envelope_with_projection(value, NativeResultProjection::KindDefined)
}

/// Classify a live dispatch result using the exact kind selected by the
/// authored canonical item reference.
///
/// Graph runtimes retain their complete `GraphResult` in the durable native
/// envelope. At the graph-expression boundary, however, a graph action exposes
/// the child graph's authored return value. Kind-directed projection keeps that
/// contract explicit and prevents arbitrary non-graph payloads that happen to
/// resemble a `GraphResult` from being unwrapped.
fn classify_envelope_for_item(value: Value, item_ref: &str) -> ActionOutcome {
    let projection = match native_result_projection(item_ref) {
        Ok(projection) => projection,
        Err(diagnostic) => return malformed_native_runtime_failure(diagnostic, None),
    };
    classify_envelope_with_projection(value, projection)
}

fn classify_callback_result(value: Value, item_ref: &str, thread: &Value) -> ActionOutcome {
    if matches!(thread.get("recorded"), Some(Value::Bool(_))) {
        // In-process service results are ordinary domain values. A service is
        // allowed to return keys such as `status` or `success`; those names are
        // native-envelope discriminators only for an actual runtime child.
        // `thread.recorded` is the daemon-authored terminator discriminator,
        // independent of whether this particular service normally records.
        ActionOutcome::Success(ActionSuccess::bare(value))
    } else {
        classify_envelope_for_item(value, item_ref)
    }
}

fn classify_envelope_with_projection(
    value: Value,
    projection: NativeResultProjection,
) -> ActionOutcome {
    let Some(obj) = value.as_object() else {
        if projection == NativeResultProjection::GraphReturn {
            return malformed_native_runtime_failure(
                "graph action returned a non-native result instead of the required runtime envelope"
                    .to_string(),
                None,
            );
        }
        return ActionOutcome::Success(ActionSuccess::bare(value));
    };

    // Any native marker is authoritative. A partial native envelope must fail
    // closed instead of falling through as successful arbitrary tool data.
    if obj.contains_key("success") || obj.contains_key("status") {
        return classify_native_runtime_envelope(value, projection);
    }

    if projection == NativeResultProjection::GraphReturn {
        return malformed_native_runtime_failure(
            "graph action returned a non-native result instead of the required runtime envelope"
                .to_string(),
            None,
        );
    }

    // Subprocess envelope: discriminated by `outcome_code`.
    if obj.contains_key("outcome_code") {
        return classify_subprocess_envelope(value);
    }

    // Has `result` but no envelope markers — bare tool data.
    ActionOutcome::Success(ActionSuccess::bare(value))
}

/// Strictly classified result received through the daemon-managed follow
/// contract. The terminal status stays typed until a serde/wire boundary.
#[derive(Debug)]
pub(crate) struct ClassifiedFollowEnvelope {
    pub(crate) outcome: ActionOutcome,
    pub(crate) child_thread_id: String,
    status: RuntimeResultStatus,
}

impl ClassifiedFollowEnvelope {
    pub(crate) const fn fanout_status(&self) -> FanoutItemStatus {
        if self.status.is_success() {
            FanoutItemStatus::Completed
        } else {
            FanoutItemStatus::Failed
        }
    }
}

/// Strictly classified cohort result received through the daemon-managed
/// follow contract. Item order is the checkpointed iteration order.
pub(crate) struct ClassifiedFollowFanoutEnvelope {
    pub(crate) items: Vec<ClassifiedFollowEnvelope>,
    pub(crate) statuses: Vec<FanoutItemStatus>,
}

/// Exact daemon-managed native result consumed by live graph dispatch.
///
/// A native marker is authoritative: once `success` or `status` is present,
/// structural drift is a failed child contract rather than arbitrary tool
/// output. Every canonical field is required, including nullable `cost`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeResultEnvelope {
    success: bool,
    status: RuntimeResultStatus,
    result: Value,
    outputs: Value,
    warnings: Vec<String>,
    cost: Value,
    /// Present when the daemon served this result from a durable effect
    /// record instead of executing; carried into the node receipt.
    #[serde(default)]
    replayed_from: Option<String>,
}

#[derive(Debug)]
struct RequiredNullableString(Option<String>);

impl<'de> Deserialize<'de> for RequiredNullableString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        serde_json::from_value(value)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// Exact daemon execute result consumed for subprocess leaves. The marker is
/// authoritative and every nullable field must still be present on the wire.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubprocessResultEnvelope {
    outcome_code: RequiredNullableString,
    result: Value,
    error: Value,
    artifacts: Vec<Value>,
    /// Present when the daemon served this result from a durable effect
    /// record instead of executing; carried into the node receipt.
    #[serde(default)]
    replayed_from: Option<String>,
}

/// Exact wire shape written by `managed_runtime_envelope` and spliced into a
/// follow resume checkpoint. Every field is required, including nullable
/// `cost`; unknown fields and legacy status spellings are rejected by serde.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FollowResultEnvelope {
    projection: String,
    success: bool,
    child_thread_id: String,
    status: RuntimeResultStatus,
    result: Value,
    cost: Value,
    #[serde(default)]
    reads: Option<ryeos_runtime::envelope::FollowReads>,
}

/// A followed worker child's settled value is its own outcome record: an
/// object naming its `outcome_kind` beside the child thread, status, partial
/// result and cost. A failure value of that shape is surfaced whole so the
/// graph can branch on the kind and read the partial result.
fn worker_outcome(result: &Value) -> Option<Value> {
    let object = result.as_object()?;
    (object.get("outcome_kind").is_some_and(Value::is_string)
        && object.get("child_thread_id").is_some_and(Value::is_string))
    .then(|| result.clone())
}

/// A followed child that the run deadline stopped has no outcome record of its
/// own, so the graph is given the same shape a worker child reports: the
/// `deadline` classification beside the child thread, status and partial
/// result. A recovery node can then branch on `state._outcome.outcome_kind`.
fn deadline_outcome(
    status: RuntimeResultStatus,
    child_thread_id: &str,
    result: &Value,
) -> Option<Value> {
    (status == RuntimeResultStatus::TimedOut).then(|| {
        json!({
            "outcome_kind": ryeos_runtime::envelope::status_outcome_kind(status),
            "child_thread_id": child_thread_id,
            "status": status.as_str(),
            "result": result,
        })
    })
}

/// A followed child that failed with a structured runtime failure and has no
/// outcome record of its own is given a generic one: the status classification
/// and the failure's own `failure_code`, beside the child thread and the
/// failure value. A recovery node can branch on `state._outcome.failure_code`
/// without the graph runtime knowing what any code means.
fn failure_code_outcome(
    status: RuntimeResultStatus,
    child_thread_id: &str,
    result: &Value,
    failure: Option<&ryeos_runtime::RuntimeFailure>,
) -> Option<Value> {
    let failure = failure?;
    Some(json!({
        "outcome_kind": ryeos_runtime::envelope::status_outcome_kind(status),
        "failure_code": failure.code,
        "failure_origin": failure.origin.as_str(),
        "child_thread_id": child_thread_id,
        "status": status.as_str(),
        "result": result,
    }))
}

/// Failure code the daemon gives a cohort member it cancelled before launch
/// because the cohort's shared spend budget was exhausted.
const BUDGET_EXHAUSTED_FAILURE_CODE: &str = "budget_exhausted";

/// Whether a failed follow item is a member cancelled before launch because
/// the cohort's shared spend budget was exhausted, read from the structured
/// outcome the item's typed runtime failure produced.
pub(crate) fn failure_is_budget_exhausted(failure: &ActionFailure) -> bool {
    failure
        .outcome
        .as_ref()
        .and_then(|outcome| outcome.get("failure_code"))
        .and_then(Value::as_str)
        == Some(BUDGET_EXHAUSTED_FAILURE_CODE)
}

/// Exact cohort wrapper written by the daemon's follow join. Every field is
/// required and unknown fields are rejected before graph execution resumes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FollowFanoutResumeEnvelope {
    fanout: bool,
    items: Vec<Value>,
    statuses: Vec<FanoutItemStatus>,
    failed: usize,
    expected: usize,
}

/// Parse and classify a canonical daemon-managed follow result.
///
/// Follow results are not arbitrary tool values: accepting a bare value or a
/// partial native envelope would let corrupt checkpoint data silently become a
/// successful child result. `continued` is an intermediate link in the child
/// continuation chain and is never a terminal follow result. For every other
/// closed status, `success` must agree exactly with the status outcome.
#[cfg(test)]
fn classify_follow_envelope(value: Value) -> Result<ClassifiedFollowEnvelope, String> {
    classify_follow_envelope_value(value)
}

/// Classify a single followed child using the canonical item ref captured in
/// the checkpointed action. A graph child exposes its authored return to the
/// resumed parent; every other kind retains its kind-defined native result.
pub(crate) fn classify_follow_envelope_for_item(
    value: Value,
    item_ref: &str,
) -> Result<ClassifiedFollowEnvelope, String> {
    // The daemon has already applied the kind-owned action projection before
    // persisting this bounded resume envelope. Still reject a corrupt
    // checkpointed item reference instead of silently accepting it.
    let _ = native_result_projection(item_ref)?;
    classify_follow_envelope_value(value)
}

fn classify_follow_envelope_value(value: Value) -> Result<ClassifiedFollowEnvelope, String> {
    let envelope: FollowResultEnvelope = serde_json::from_value(value)
        .map_err(|error| format!("malformed follow result envelope: {error}"))?;
    let FollowResultEnvelope {
        projection,
        success,
        child_thread_id: envelope_child_thread_id,
        status,
        result,
        cost,
        reads,
    } = envelope;
    if let Some(reads) = &reads {
        reads
            .validate()
            .map_err(|error| format!("malformed follow result envelope reads: {error}"))?;
    }

    if projection != ryeos_runtime::envelope::FOLLOW_ACTION_RESULT_PROJECTION {
        return Err(format!(
            "malformed follow result envelope: projection `{projection}` is not `{}`",
            ryeos_runtime::envelope::FOLLOW_ACTION_RESULT_PROJECTION
        ));
    }

    ryeos_runtime::validate_runtime_thread_id(&envelope_child_thread_id)
        .map_err(|error| format!("malformed follow result envelope: {error}"))?;

    if status == RuntimeResultStatus::Continued {
        return Err(
            "malformed follow result envelope: status `continued` is an intermediate child-chain handoff, not a terminal follow result"
                .to_string(),
        );
    }
    if success != status.is_success() {
        return Err(format!(
            "malformed follow result envelope: success={success} contradicts terminal status `{}`",
            status.as_str()
        ));
    }
    let cost = if cost.is_null() {
        None
    } else {
        let cost: RuntimeCost = serde_json::from_value(cost)
            .map_err(|error| format!("malformed follow result envelope cost: {error}"))?;
        cost.validate()
            .map_err(|error| format!("malformed follow result envelope cost: {error}"))?;
        Some(cost)
    };

    let child_thread_id = envelope_child_thread_id.clone();
    let outcome = if status.is_success() {
        ActionOutcome::Success(ActionSuccess {
            result,
            cost,
            child_thread_id: Some(envelope_child_thread_id),
            replayed_from: None,
            dispatch: None,
            reads,
        })
    } else {
        let structured_failure = parse_runtime_failure(&result);
        let failure_outcome = worker_outcome(&result)
            .or_else(|| deadline_outcome(status, &envelope_child_thread_id, &result))
            .or_else(|| {
                failure_code_outcome(
                    status,
                    &envelope_child_thread_id,
                    &result,
                    structured_failure.as_ref(),
                )
            });
        let mut runtime_failure_contract_error = runtime_failure_contract_error(&result);
        if let Some(failure) = structured_failure.as_ref()
            && failure.diagnostic_locator.thread_id != envelope_child_thread_id
        {
            let mismatch = format!(
                "RuntimeFailure diagnostic thread `{}` does not match follow child `{}`",
                failure.diagnostic_locator.thread_id, envelope_child_thread_id
            );
            runtime_failure_contract_error = Some(match runtime_failure_contract_error {
                Some(error) => format!("{error}; {mismatch}"),
                None => mismatch,
            });
        }
        let child_thread_id = Some(envelope_child_thread_id);
        let mut diagnostic = format!("child runtime failed (status: {})", status.as_str());
        if let Some(detail) = native_result_failure_detail(&result) {
            diagnostic.push_str(&format!(
                "; {}",
                excerpt(&detail, NATIVE_FAILURE_DIAGNOSTIC_CHARS)
            ));
        }
        if let Some(contract_error) = runtime_failure_contract_error.as_deref() {
            diagnostic.push_str(&format!(
                "; runtime failure contract invalid: {contract_error}"
            ));
        }
        if let Some(child_thread_id) = child_thread_id.as_deref() {
            diagnostic.push_str(&format!(
                "; child_thread_id={child_thread_id}; full child diagnostic: \
                 `ryeos thread tail {child_thread_id}`"
            ));
        }
        ActionOutcome::Failure(ActionFailure {
            diagnostic,
            cost,
            retryable: structured_failure
                .as_ref()
                .is_some_and(|failure| failure.retryable)
                && runtime_failure_contract_error.is_none(),
            child_thread_id,
            integrity: runtime_failure_contract_error.is_some(),
            dispatch: None,
            outcome: failure_outcome,
        })
    };

    Ok(ClassifiedFollowEnvelope {
        outcome,
        child_thread_id,
        status,
    })
}

/// Parse and classify the exact daemon-managed cohort result for a checkpointed
/// follow fanout. Structural drift is checkpoint corruption, not an authored
/// child failure, so callers must reject an error before applying `on_error`.
pub(crate) fn classify_follow_fanout_envelope(
    value: Value,
    item_refs: &[String],
) -> Result<ClassifiedFollowFanoutEnvelope, String> {
    let envelope: FollowFanoutResumeEnvelope = serde_json::from_value(value)
        .map_err(|error| format!("malformed follow fanout wrapper: {error}"))?;
    let FollowFanoutResumeEnvelope {
        fanout,
        items,
        statuses,
        failed,
        expected,
    } = envelope;

    if !fanout {
        return Err("malformed follow fanout wrapper: `fanout` must be true".to_string());
    }
    if item_refs.is_empty() {
        return Err(
            "malformed follow fanout wrapper: checkpointed cohort must contain at least one item"
                .to_string(),
        );
    }
    if expected != items.len() || items.len() != item_refs.len() || statuses.len() != items.len() {
        return Err(
            "malformed follow fanout wrapper: inconsistent expected/items/statuses/snapshot cardinality"
                .to_string(),
        );
    }
    let declared_failed = statuses
        .iter()
        .filter(|status| **status == FanoutItemStatus::Failed)
        .count();
    if failed != declared_failed {
        return Err(format!(
            "malformed follow fanout wrapper: failed={failed}, but typed statuses contain {declared_failed} failed items"
        ));
    }

    let mut aggregate_cost = RuntimeCost {
        input_tokens: 0,
        output_tokens: 0,
        total_usd: ryeos_runtime::envelope::UsdNanos::ZERO,
        basis: Some(ryeos_runtime::envelope::COST_BASIS_ROLLUP.to_string()),
        usage_status: Default::default(),
    };
    let mut classified = Vec::with_capacity(items.len());
    for (index, ((item, declared_status), item_ref)) in items
        .into_iter()
        .zip(statuses.iter())
        .zip(item_refs.iter())
        .enumerate()
    {
        let item = classify_follow_envelope_for_item(item, item_ref)
            .map_err(|error| format!("follow fanout item {index}: {error}"))?;
        if item.fanout_status() != *declared_status {
            return Err(format!(
                "malformed follow fanout wrapper: item {index} status contradicts its terminal envelope outcome"
            ));
        }
        let cost = match &item.outcome {
            ActionOutcome::Success(success) => success.cost.as_ref(),
            ActionOutcome::Failure(failure) => failure.cost.as_ref(),
        };
        if let Some(cost) = cost {
            aggregate_cost.checked_accumulate(cost).map_err(|error| {
                format!("malformed follow fanout wrapper: aggregate cost is invalid: {error}")
            })?;
        }
        classified.push(item);
    }

    Ok(ClassifiedFollowFanoutEnvelope {
        items: classified,
        statuses,
    })
}

fn classify_native_runtime_envelope(
    value: Value,
    projection: NativeResultProjection,
) -> ActionOutcome {
    let envelope: NativeResultEnvelope = match serde_json::from_value(value) {
        Ok(envelope) => envelope,
        Err(error) => {
            return malformed_native_runtime_failure(
                format!("malformed native runtime envelope: {error}"),
                None,
            );
        }
    };
    let NativeResultEnvelope {
        success,
        status,
        result,
        outputs,
        warnings: _warnings,
        cost,
        replayed_from,
    } = envelope;
    let cost = match parse_native_cost(cost) {
        Ok(cost) => cost,
        Err(diagnostic) => {
            return ActionOutcome::Failure(ActionFailure {
                diagnostic,
                cost: None,
                retryable: false,
                child_thread_id: None,
                integrity: true,
                dispatch: None,
                outcome: None,
            });
        }
    };
    if success != status.is_success() {
        return malformed_native_runtime_failure(
            format!(
                "native runtime envelope success={success} contradicts terminal status `{}`",
                status.as_str()
            ),
            cost,
        );
    }
    if status.is_success() {
        match native_success_value(result, outputs, projection) {
            Ok(result) => ActionOutcome::Success(ActionSuccess {
                result,
                cost,
                child_thread_id: None,
                replayed_from,
                dispatch: None,
                reads: None,
            }),
            Err(diagnostic) => malformed_native_runtime_failure(diagnostic, cost),
        }
    } else {
        // A failed native child (e.g. a directive that burned tokens then
        // errored) still reports `cost` — preserve it.
        let structured_failure = parse_runtime_failure(&result);
        let runtime_failure_contract_error = runtime_failure_contract_error(&result);
        let mut diagnostic = describe_native_failure(&result, status);
        if let Some(contract_error) = runtime_failure_contract_error.as_deref() {
            diagnostic.push_str(&format!(
                "; runtime failure contract invalid: {contract_error}"
            ));
        }
        ActionOutcome::Failure(ActionFailure {
            diagnostic,
            cost,
            retryable: structured_failure
                .as_ref()
                .is_some_and(|failure| failure.retryable)
                && runtime_failure_contract_error.is_none(),
            child_thread_id: structured_failure.map(|failure| failure.diagnostic_locator.thread_id),
            integrity: runtime_failure_contract_error.is_some(),
            dispatch: None,
            outcome: None,
        })
    }
}

fn malformed_native_runtime_failure(
    diagnostic: String,
    cost: Option<RuntimeCost>,
) -> ActionOutcome {
    ActionOutcome::Failure(ActionFailure {
        diagnostic,
        cost,
        retryable: false,
        child_thread_id: None,
        integrity: true,
        dispatch: None,
        outcome: None,
    })
}

fn classify_subprocess_envelope(value: Value) -> ActionOutcome {
    let envelope: SubprocessResultEnvelope = match serde_json::from_value(value) {
        Ok(envelope) => envelope,
        Err(error) => {
            return ActionOutcome::Failure(ActionFailure {
                diagnostic: format!("malformed subprocess result envelope: {error}"),
                cost: None,
                retryable: false,
                child_thread_id: None,
                integrity: true,
                dispatch: None,
                outcome: None,
            });
        }
    };
    let SubprocessResultEnvelope {
        outcome_code: RequiredNullableString(outcome_code),
        result,
        error,
        artifacts: _artifacts,
        replayed_from,
    } = envelope;
    if error.is_null() {
        ActionOutcome::Success(ActionSuccess {
            result,
            cost: None,
            child_thread_id: None,
            replayed_from,
            dispatch: None,
            reads: None,
        })
    } else {
        ActionOutcome::Failure(ActionFailure {
            diagnostic: describe_subprocess_failure(outcome_code.as_deref(), &error),
            cost: None,
            retryable: false,
            child_thread_id: None,
            integrity: false,
            dispatch: None,
            outcome: None,
        })
    }
}

/// Graph-visible success value for a native-runtime envelope.
///
/// A graph runtime's durable result is the complete typed `GraphResult`, but
/// an authored graph action observes only that DTO's `result` field. Other
/// native kinds retain their kind-defined result projection: directives with
/// declared outputs expose `{result, outputs}`, while a native return with no
/// outputs exposes its bare result.
fn native_success_value(
    result: Value,
    outputs: Value,
    projection: NativeResultProjection,
) -> Result<Value, String> {
    match projection {
        NativeResultProjection::GraphReturn => {
            ryeos_runtime::graph_result::project_graph_action_result(result, outputs)
        }
        NativeResultProjection::KindDefined => Ok(
            ryeos_runtime::envelope::project_kind_defined_action_result(result, outputs),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeResultProjection {
    KindDefined,
    GraphReturn,
}

fn native_result_projection(item_ref: &str) -> Result<NativeResultProjection, String> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)
        .map_err(|error| format!("invalid dispatched item reference `{item_ref}`: {error}"))?;
    Ok(if canonical.kind == "graph" {
        NativeResultProjection::GraphReturn
    } else {
        NativeResultProjection::KindDefined
    })
}

/// Parse the required nullable `cost` field of a native envelope into a typed
/// `RuntimeCost`. A null `cost` yields `None` — cost is never invented for a
/// child that did not report it. A present-but-malformed
/// `cost` (contract drift between the child runtime and the cost schema)
/// fails the leaf closed so a nominal success can never silently undercount.
fn parse_native_cost(raw: Value) -> Result<Option<RuntimeCost>, String> {
    if raw.is_null() {
        return Ok(None);
    }
    let cost: RuntimeCost = serde_json::from_value(raw)
        .map_err(|error| format!("native runtime envelope has malformed cost: {error}"))?;
    cost.validate()
        .map_err(|error| format!("native runtime envelope has invalid cost: {error}"))?;
    Ok(Some(cost))
}

fn describe_subprocess_failure(outcome_code: Option<&str>, error: &Value) -> String {
    let code = outcome_code.unwrap_or("unknown");
    let exit_code = error.get("exit_code").and_then(Value::as_i64);
    let stderr = error
        .get("stderr")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let stdout = error
        .get("stdout")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut msg = format!("tool failed (outcome_code: {code}");
    if let Some(ec) = exit_code {
        msg.push_str(&format!(", exit_code: {ec}"));
    }
    msg.push(')');
    // Keep the TAIL of the process streams: a traceback's actual error is
    // its last lines, and the daemon already tail-caps `error.stderr`, so a
    // head excerpt here would cut exactly the part an autopsy needs. (The
    // full daemon-capped tail stays durable on the tool child's own
    // `thread_failed` event.)
    if let Some(se) = stderr {
        msg.push_str(&format!("; stderr: {}", tail_excerpt(se, 800)));
    } else if let Some(so) = stdout {
        msg.push_str(&format!("; stdout: {}", tail_excerpt(so, 800)));
    }
    msg
}

fn describe_native_failure(result: &Value, status: RuntimeResultStatus) -> String {
    let mut msg = format!("child runtime failed (status: {})", status.as_str());
    if let Some(detail) = native_result_failure_detail(result) {
        msg.push_str(&format!(
            "; {}",
            excerpt(&detail, NATIVE_FAILURE_DIAGNOSTIC_CHARS)
        ));
    }
    msg
}

/// Extract a diagnostic from the required result payload of a canonical
/// native envelope. The canonical contract has no top-level `error` field;
/// failures carry their detail in `result`.
fn native_result_failure_detail(result: &Value) -> Option<String> {
    let non_empty = |s: &str| -> Option<String> {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    if let Some(failure) = parse_runtime_failure(result) {
        return non_empty(&failure.summary);
    }
    if let Some(s) = result.as_str().and_then(non_empty) {
        return Some(s);
    }
    if let Some(res_obj) = result.as_object() {
        if let Some(s) = res_obj
            .get("error")
            .and_then(Value::as_str)
            .and_then(non_empty)
        {
            return Some(s);
        }
        // Last resort: a compact JSON excerpt so the diagnostic is not
        // reduced to just `status`.
        return Some(result.to_string());
    }
    None
}

fn parse_runtime_failure(result: &Value) -> Option<ryeos_runtime::RuntimeFailure> {
    let failure: ryeos_runtime::RuntimeFailure = serde_json::from_value(result.clone()).ok()?;
    failure.validate().ok().map(|()| failure)
}

fn runtime_failure_contract_error(result: &Value) -> Option<String> {
    if result.get("kind").and_then(Value::as_str) != Some(ryeos_runtime::RUNTIME_FAILURE_KIND) {
        return None;
    }
    match serde_json::from_value::<ryeos_runtime::RuntimeFailure>(result.clone()) {
        Ok(failure) => failure.validate().err(),
        Err(error) => Some(format!("malformed versioned RuntimeFailure: {error}")),
    }
}

/// Truncate a diagnostic excerpt at a char boundary so it never splits a
/// multi-byte UTF-8 sequence.
fn excerpt(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max).collect();
        format!("{truncated}… [truncated]")
    }
}

/// Tail-preserving excerpt for process streams, where the cause lands at
/// the END (tracebacks, final `logger.error` lines).
fn tail_excerpt(s: &str, max: usize) -> String {
    let total = s.chars().count();
    if total <= max {
        s.to_string()
    } else {
        let tail: String = s.chars().skip(total - max).collect();
        format!("[truncated …]{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_runtime::callback::{CallbackError, DispatchActionRequest};
    use std::sync::{Arc, Mutex};

    fn make_mock_client(results: Vec<Value>) -> CallbackClient {
        let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
            Arc::new(MockClient::new(results));
        CallbackClient::from_inner(inner, "T-test", "/project", "tat-test")
    }

    fn make_mock_client_with_child(results: Vec<Value>, child_thread_id: &str) -> CallbackClient {
        let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
            Arc::new(MockClient::with_child(results, child_thread_id));
        CallbackClient::from_inner(inner, "T-test", "/project", "tat-test")
    }

    fn live_dispatch_value() -> Value {
        serde_json::to_value(ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
            source: ryeos_runtime::callback_contract::RuntimeDispatchSource::Executed,
            effect_class: ryeos_runtime::callback_contract::RuntimeDispatchEffectClass::Live,
            action_digest: "a".repeat(64),
            effect_identity: None,
            publication:
                ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable,
            record_hash: None,
            replayed_from: None,
            result_projection:
                ryeos_runtime::callback_contract::DispatchResultProjection::DispatchedSubject,
        })
        .unwrap()
    }

    #[test]
    fn service_invocation_metadata_is_not_a_spawned_child() {
        for recorded in [false, true] {
            let (child, error) = callback_child_thread_identity(&json!({
                "thread_id": "svc-1786320000000-deadbeef",
                "recorded": recorded,
                "kind": "service_run",
            }));
            assert!(child.is_none());
            assert!(error.is_none());
        }
    }

    #[test]
    fn recorded_inline_service_child_is_a_spawned_child() {
        let (child, error) = callback_child_thread_identity(&json!({
            "thread_id": "T-inline_child_1",
            "recorded": true,
            "kind": "service_run",
        }));
        assert_eq!(child.as_deref(), Some("T-inline_child_1"));
        assert!(error.is_none());
    }

    #[test]
    fn recorded_inline_service_child_retains_strict_runtime_identity() {
        let (child, error) = callback_child_thread_identity(&json!({
            "thread_id": "not a thread id",
            "recorded": true,
        }));
        assert!(child.is_none());
        assert!(
            error.is_some(),
            "a recorded non-invocation id must validate"
        );
    }

    #[test]
    fn unrecorded_service_read_never_spawns_a_child() {
        let (child, error) = callback_child_thread_identity(&json!({
            "thread_id": "T-inline_child_1",
            "recorded": false,
        }));
        assert!(child.is_none());
        assert!(error.is_none());
    }

    #[test]
    fn service_invocation_metadata_requires_a_boolean_discriminator() {
        let (child, error) = callback_child_thread_identity(&json!({
            "thread_id": "svc-1786320000000-deadbeef",
            "recorded": "false",
        }));
        assert!(child.is_none());
        assert_eq!(
            error.as_deref(),
            Some("service invocation recorded marker is not a boolean")
        );
    }

    #[test]
    fn native_child_metadata_retains_strict_runtime_identity() {
        let (child, error) = callback_child_thread_identity(&json!({"thread_id": "T-child_1"}));
        assert_eq!(child.as_deref(), Some("T-child_1"));
        assert!(error.is_none());

        let (child, error) =
            callback_child_thread_identity(&json!({"thread_id": "svc-not-a-child"}));
        assert!(child.is_none());
        assert_eq!(error.as_deref(), Some("runtime thread_id is invalid"));
    }

    struct MockClient {
        results: Mutex<Vec<Value>>,
        child_thread_id: Option<String>,
        dispatch: Value,
    }

    impl MockClient {
        fn new(results: Vec<Value>) -> Self {
            Self {
                results: Mutex::new(results),
                child_thread_id: None,
                dispatch: live_dispatch_value(),
            }
        }

        fn with_child(results: Vec<Value>, child_thread_id: &str) -> Self {
            Self {
                results: Mutex::new(results),
                child_thread_id: Some(child_thread_id.to_string()),
                dispatch: live_dispatch_value(),
            }
        }

        fn with_dispatch(
            results: Vec<Value>,
            child_thread_id: Option<&str>,
            dispatch: Value,
        ) -> Self {
            Self {
                results: Mutex::new(results),
                child_thread_id: child_thread_id.map(str::to_owned),
                dispatch,
            }
        }
    }

    #[async_trait::async_trait]
    impl ryeos_runtime::callback::RuntimeCallbackAPI for MockClient {
        async fn dispatch_action(
            &self,
            _request: DispatchActionRequest,
        ) -> Result<Value, CallbackError> {
            let mut results = self.results.lock().unwrap();
            // Strict typed contract: daemon evidence is always present and
            // separate from the authored leaf result.
            if results.is_empty() {
                Ok(json!({"thread": {}, "result": {}, "dispatch": self.dispatch.clone()}))
            } else {
                Ok(json!({
                    "thread": self
                        .child_thread_id
                        .as_ref()
                        .map(|id| json!({"thread_id": id}))
                        .unwrap_or_else(|| json!({})),
                    "result": results.remove(0),
                    "dispatch": self.dispatch.clone(),
                }))
            }
        }
        async fn attach_process(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn mark_running(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn finalize_thread(
            &self,
            _: &str,
            _: ryeos_runtime::TerminalCompletion,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn get_thread(&self, id: &str) -> Result<Value, CallbackError> {
            Ok(
                json!({"thread": {"status": "continued", "successor_thread_id": "cont-next", "id": id}}),
            )
        }
        async fn request_continuation(
            &self,
            _: &str,
            _: Option<&str>,
            _: ryeos_runtime::TerminalCompletion,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn append_event(&self, _: &str, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn append_events(
            &self,
            _: &str,
            _: Vec<Value>,
            _: ryeos_runtime::callback::EventAppendOptions,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn replay_events(&self, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn bundle_events_append(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn bundle_events_read_chain(
            &self,
            _: &str,
            _: Value,
        ) -> Result<Value, CallbackError> {
            Ok(json!({"events": []}))
        }
        async fn bundle_events_scan(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({"events": []}))
        }
        async fn vault_put(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn vault_get(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn vault_delete(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn vault_list(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({"keys": []}))
        }
        async fn claim_commands(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn complete_command(
            &self,
            _: &str,
            _: i64,
            _: &str,
            _: Value,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn publish_artifact(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn get_facets(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
    }

    /// Mock that records the `action` of the last dispatch so a test can
    /// assert what the graph forwarded across the callback wire.
    struct CapturingClient {
        last: Arc<Mutex<Option<ryeos_runtime::callback::ActionPayload>>>,
    }

    #[async_trait::async_trait]
    impl ryeos_runtime::callback::RuntimeCallbackAPI for CapturingClient {
        async fn dispatch_action(
            &self,
            request: DispatchActionRequest,
        ) -> Result<Value, CallbackError> {
            *self.last.lock().unwrap() = Some(request.action);
            Ok(json!({
                "thread": {},
                "result": {},
                "dispatch": live_dispatch_value(),
            }))
        }
        async fn attach_process(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn mark_running(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn finalize_thread(
            &self,
            _: &str,
            _: ryeos_runtime::TerminalCompletion,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn get_thread(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn request_continuation(
            &self,
            _: &str,
            _: Option<&str>,
            _: ryeos_runtime::TerminalCompletion,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn append_event(&self, _: &str, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn append_events(
            &self,
            _: &str,
            _: Vec<Value>,
            _: ryeos_runtime::callback::EventAppendOptions,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn replay_events(&self, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn bundle_events_append(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn bundle_events_read_chain(
            &self,
            _: &str,
            _: Value,
        ) -> Result<Value, CallbackError> {
            Ok(json!({"events": []}))
        }
        async fn bundle_events_scan(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({"events": []}))
        }
        async fn vault_put(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn vault_get(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn vault_delete(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn vault_list(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({"keys": []}))
        }
        async fn claim_commands(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn complete_command(
            &self,
            _: &str,
            _: i64,
            _: &str,
            _: Value,
        ) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn publish_artifact(&self, _: &str, _: Value) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
        async fn get_facets(&self, _: &str) -> Result<Value, CallbackError> {
            Ok(json!({}))
        }
    }

    #[tokio::test]
    async fn forwards_call_block_to_callback() {
        let last = Arc::new(Mutex::new(None));
        let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
            Arc::new(CapturingClient { last: last.clone() });
        let client = CallbackClient::from_inner(inner, "T-test", "/project", "tat-test");

        let action = json!({
            "item_id": "knowledge:arc/resources",
            "ref_bindings": {},
            "params": {},
            "call": { "method": "query", "args": { "query": "hint", "limit": 5 } },
        });
        dispatch_action(&client, &action, "T-test", "/project", None, None)
            .await
            .expect("dispatch ok");

        let forwarded = last.lock().unwrap().take().expect("action captured");
        let call = forwarded.call.expect("call forwarded");
        assert_eq!(call.method(), Some("query"));
        assert_eq!(call.args().unwrap()["limit"], 5);
    }

    #[tokio::test]
    async fn forwards_launch_window_to_callback() {
        let last = Arc::new(Mutex::new(None));
        let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
            Arc::new(CapturingClient { last: last.clone() });
        let client = CallbackClient::from_inner(inner, "T-test", "/project", "tat-test");

        let action = json!({
            "item_id": "graph:t/leaf",
            "ref_bindings": {},
            "params": {},
            "thread": "detached",
            "launch_window": { "key": "gr-1:fan", "width": 12 },
        });
        dispatch_action(&client, &action, "T-test", "/project", None, None)
            .await
            .expect("dispatch ok");

        let forwarded = last.lock().unwrap().take().expect("action captured");
        let window = forwarded.launch_window.expect("launch_window forwarded");
        assert_eq!(window.key, "gr-1:fan");
        assert_eq!(window.width, 12);
    }

    #[tokio::test]
    async fn malformed_launch_window_fails_loudly() {
        let client = make_mock_client(vec![]);
        let action = json!({
            "item_id": "graph:t/leaf",
            "ref_bindings": {},
            "thread": "detached",
            "launch_window": { "width": "twelve" },
        });
        let err = dispatch_action(&client, &action, "T-test", "/project", None, None)
            .await
            .expect_err("malformed launch_window must fail");
        assert!(err.to_string().contains("launch_window"), "got: {err}");
    }

    #[tokio::test]
    async fn omits_call_block_when_absent() {
        let last = Arc::new(Mutex::new(None));
        let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
            Arc::new(CapturingClient { last: last.clone() });
        let client = CallbackClient::from_inner(inner, "T-test", "/project", "tat-test");

        let action = json!({ "item_id": "tool:t/echo", "ref_bindings": {}, "params": {} });
        dispatch_action(&client, &action, "T-test", "/project", None, None)
            .await
            .expect("dispatch ok");

        let forwarded = last.lock().unwrap().take().expect("action captured");
        assert!(forwarded.call.is_none(), "no call block → None");
    }

    #[tokio::test]
    async fn null_call_block_treated_as_absent() {
        let last = Arc::new(Mutex::new(None));
        let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
            Arc::new(CapturingClient { last: last.clone() });
        let client = CallbackClient::from_inner(inner, "T-test", "/project", "tat-test");

        // Parity with `/execute`'s `Option<MethodCall>`: explicit null == absent.
        let action =
            json!({ "item_id": "tool:t/echo", "ref_bindings": {}, "params": {}, "call": null });
        dispatch_action(&client, &action, "T-test", "/project", None, None)
            .await
            .expect("dispatch ok");

        let forwarded = last.lock().unwrap().take().expect("action captured");
        assert!(forwarded.call.is_none(), "call: null → None");
    }

    #[tokio::test]
    async fn graph_dispatch_does_not_inject_parent_context_for_budgeted_children() {
        let cases = ["directive:team/child", "graph:team/subgraph"];
        for item_id in cases {
            let last = Arc::new(Mutex::new(None));
            let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
                Arc::new(CapturingClient { last: last.clone() });
            let client = CallbackClient::from_inner(inner, "T-test", "/project", "tat-test");

            let action = json!({
                "item_id": item_id,
                "ref_bindings": {},
                "params": {"user_input": "kept"},
            });
            dispatch_action(&client, &action, "T-test", "/project", None, None)
                .await
                .expect("dispatch ok");

            let forwarded = last.lock().unwrap().take().expect("action captured");
            assert_eq!(forwarded.params, json!({"user_input": "kept"}));
        }
    }

    #[tokio::test]
    async fn malformed_call_block_fails_loudly() {
        let client = make_mock_client(vec![]);
        let action = json!({
            "item_id": "knowledge:arc/resources",
            "ref_bindings": {},
            "params": {},
            "call": { "op": "query" }, // unknown field — deny_unknown_fields
        });
        let err = dispatch_action(&client, &action, "T-test", "/project", None, None)
            .await
            .expect_err("malformed call must fail");
        assert!(
            err.to_string().contains("invalid `call` block"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn inline_continuation_is_a_loud_error() {
        // Inline continuation-chasing is retired: a non-follow action whose leaf
        // returns a continuation_id must FAIL loudly (directing the author to
        // `follow: true`), never silently block chasing the chain.
        let client = make_mock_client(vec![json!({"continuation_id": "cont-1"})]);
        let action = json!({"item_id": "tool:test/deep", "ref_bindings": {}});
        let outcome = dispatch_action(&client, &action, "t-1", "/tmp/test", None, None)
            .await
            .unwrap();
        let failure = expect_action_failure(outcome);
        assert!(
            failure.diagnostic.contains("continuation_id") && failure.diagnostic.contains("follow"),
            "expected a loud inline-continuation error mentioning follow, got: {}",
            failure.diagnostic
        );
    }

    #[tokio::test]
    async fn failed_native_dispatch_preserves_spawned_child_thread_id() {
        let client = make_mock_client_with_child(
            vec![json!({
                "success": false,
                "status": RuntimeResultStatus::Failed,
                "result": {"error": "child failed"},
                "outputs": null,
                "warnings": [],
                "cost": null,
            })],
            "T-child-failed",
        );
        let action = json!({"item_id": "directive:test/child", "ref_bindings": {}});
        let outcome = dispatch_action(&client, &action, "T-parent", "/tmp/test", None, None)
            .await
            .expect("dispatch response");
        let failure = expect_action_failure(outcome);
        assert_eq!(failure.child_thread_id.as_deref(), Some("T-child-failed"));
        assert!(failure.diagnostic.contains("child failed"));
        assert!(
            failure
                .diagnostic
                .contains("ryeos thread tail T-child-failed")
        );
    }

    #[tokio::test]
    async fn direct_dispatch_rejects_unsafe_callback_child_thread_id() {
        let client = make_mock_client_with_child(
            vec![json!({
                "success": true,
                "status": RuntimeResultStatus::Completed,
                "result": {"ok": true},
                "outputs": null,
                "warnings": [],
                "cost": null,
            })],
            "T-child;tail",
        );
        let action = json!({"item_id": "directive:test/child", "ref_bindings": {}});
        let outcome = dispatch_action(&client, &action, "T-parent", "/tmp/test", None, None)
            .await
            .expect("dispatch response");
        let failure = expect_action_failure(outcome);
        assert!(failure.integrity);
        assert!(failure.child_thread_id.is_none());
        assert!(
            failure
                .diagnostic
                .contains("invalid dispatched child identity")
        );
    }

    // ── classify_envelope ──────────────────────────────────────────────

    fn expect_success(outcome: ActionOutcome) -> Value {
        expect_action_success(outcome).result
    }

    fn expect_action_success(outcome: ActionOutcome) -> ActionSuccess {
        match outcome {
            ActionOutcome::Success(s) => s,
            ActionOutcome::Failure(f) => panic!("expected Success, got Failure: {}", f.diagnostic),
        }
    }

    fn expect_action_failure(outcome: ActionOutcome) -> ActionFailure {
        match outcome {
            ActionOutcome::Failure(f) => f,
            ActionOutcome::Success(s) => panic!("expected Failure, got Success: {:?}", s.result),
        }
    }

    fn classify_success(value: Value) -> Value {
        expect_success(classify_envelope(value))
    }

    fn classify_failure(value: Value) -> String {
        expect_action_failure(classify_envelope(value)).diagnostic
    }

    #[test]
    fn service_domain_status_is_not_a_native_runtime_envelope() {
        let value = json!({
            "status": "degraded",
            "missing_services": ["service:example/missing"],
        });
        let classified = expect_success(classify_callback_result(
            value.clone(),
            "service:health/status",
            &json!({"recorded": true}),
        ));
        assert_eq!(classified, value);

        let failure = expect_action_failure(classify_callback_result(
            value,
            "directive:test/child",
            &json!({"thread_id": "T-child"}),
        ));
        assert!(failure.integrity);
        assert!(
            failure
                .diagnostic
                .contains("malformed native runtime envelope")
        );
    }

    fn canonical_follow_envelope(
        success: bool,
        status: RuntimeResultStatus,
        result: Value,
    ) -> Value {
        json!({
            "projection": ryeos_runtime::envelope::FOLLOW_ACTION_RESULT_PROJECTION,
            "success": success,
            "child_thread_id": "T-follow-child",
            "status": status,
            "result": result,
            "cost": null,
        })
    }

    fn canonical_native_envelope(
        success: bool,
        status: RuntimeResultStatus,
        result: Value,
    ) -> Value {
        json!({
            "success": success,
            "status": status,
            "result": result,
            "outputs": null,
            "warnings": [],
            "cost": null,
        })
    }

    fn completed_graph_result(result: Value) -> Value {
        json!({
            "success": true,
            "graph_id": "test/child",
            "definition_ref": "graph:test/child",
            "effective_definition_digest": "sha256:test-child",
            "graph_run_id": "gr-child",
            "status": GraphRunStatus::Completed,
            "steps": 1,
            "state": {"private_child_state": true},
            "result": result,
            "node_costs": [],
            "hook_costs": [],
        })
    }

    #[test]
    fn graph_item_projects_authored_return_without_sniffing_non_graph_payloads() {
        let authored = json!({"child_ran": "sentinel"});
        let graph_result = completed_graph_result(authored.clone());
        let envelope =
            canonical_native_envelope(true, RuntimeResultStatus::Completed, graph_result.clone());

        assert_eq!(
            expect_success(classify_envelope_for_item(
                envelope.clone(),
                "graph:test/child",
            )),
            authored
        );
        assert_eq!(
            expect_success(classify_envelope_for_item(envelope, "directive:test/child",)),
            graph_result,
            "a non-graph payload is never projected based on its content"
        );
    }

    #[tokio::test]
    async fn graph_item_uses_only_authoritative_retained_effect_projection() {
        let accepted = json!({
            "schema": 1,
            "kind": "product_build_accepted_result",
            "products": [{"name": "runtime"}],
        });
        let object_hash = lillux::sha256_hex(
            lillux::canonical_json(&accepted)
                .expect("accepted fixture is canonical JSON")
                .as_bytes(),
        );
        let record_hash = "cd".repeat(32);

        for replayed in [false, true] {
            let evidence = ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
                source: if replayed {
                    ryeos_runtime::callback_contract::RuntimeDispatchSource::EffectRecord
                } else {
                    ryeos_runtime::callback_contract::RuntimeDispatchSource::Executed
                },
                effect_class:
                    ryeos_runtime::callback_contract::RuntimeDispatchEffectClass::Recorded,
                action_digest: "ab".repeat(32),
                effect_identity: Some("bc".repeat(32)),
                publication: if replayed {
                    ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable
                } else {
                    ryeos_runtime::callback_contract::RuntimeDispatchPublication::Inserted
                },
                record_hash: Some(record_hash.clone()),
                replayed_from: replayed.then_some(record_hash.clone()),
                result_projection:
                    ryeos_runtime::callback_contract::DispatchResultProjection::RetainedEffect {
                        retained_result: ryeos_runtime::callback_contract::RetainedEffectResult::ProductBuildAcceptedResult {
                            object_hash: object_hash.clone(),
                        },
                    },
            };
            let mut retained_envelope = json!({
                "outcome_code": null,
                "result": accepted,
                "error": null,
                "artifacts": [],
            });
            if replayed {
                retained_envelope["replayed_from"] = json!(record_hash);
            }
            let inner: Arc<dyn ryeos_runtime::callback::RuntimeCallbackAPI> =
                Arc::new(MockClient::with_dispatch(
                    vec![retained_envelope],
                    (!replayed).then_some("T-product-producer"),
                    serde_json::to_value(&evidence).unwrap(),
                ));
            let client = CallbackClient::from_inner(inner, "T-parent", "/project", "tat-test");
            let action = json!({"item_id": "graph:test/recorded-producer", "ref_bindings": {}});
            let success = expect_action_success(
                dispatch_action(&client, &action, "T-parent", "/project", None, None)
                    .await
                    .expect("retained graph dispatch"),
            );

            assert_eq!(success.result, accepted);
            assert_eq!(success.replayed_from, evidence.replayed_from);
            assert_eq!(
                success.child_thread_id.as_deref(),
                (!replayed).then_some("T-product-producer")
            );
            assert_eq!(success.dispatch.as_ref(), Some(&evidence));
        }
    }

    #[test]
    fn single_graph_follow_projects_authored_return() {
        let authored = json!({"child_ran": "sentinel"});
        let classified = classify_follow_envelope_for_item(
            canonical_follow_envelope(true, RuntimeResultStatus::Completed, authored.clone()),
            "graph:test/child",
        )
        .expect("canonical graph follow envelope");

        assert_eq!(expect_success(classified.outcome), authored);
    }

    #[test]
    fn failed_follow_preserves_child_thread_diagnostic_reference() {
        let envelope = canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            json!({
                "kind": "runtime_failure",
                "version": 2,
                "origin": "platform",
                "code": "provider_accounting_invalid",
                "summary": "precise child failure",
                "diagnostic_locator": {
                    "thread_id": "T-follow-child",
                    "turn": 2,
                    "event_type": "thread_failed"
                },
                "retryable": false
            }),
        );

        let classified = classify_follow_envelope_for_item(envelope, "directive:test/child")
            .expect("canonical failed follow envelope");
        let failure = expect_action_failure(classified.outcome);
        assert_eq!(failure.child_thread_id.as_deref(), Some("T-follow-child"));
        assert!(failure.diagnostic.contains("precise child failure"));
        assert!(
            failure
                .diagnostic
                .contains("ryeos thread tail T-follow-child")
        );
    }

    #[test]
    fn canonical_follow_envelope_supplies_child_id_for_unstructured_failure_payload() {
        let envelope = canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            json!("unstructured child failure"),
        );

        let classified = classify_follow_envelope_for_item(envelope, "graph:test/child")
            .expect("canonical failed follow envelope");
        let failure = expect_action_failure(classified.outcome);
        assert_eq!(failure.child_thread_id.as_deref(), Some("T-follow-child"));
        assert!(
            failure
                .diagnostic
                .contains("ryeos thread tail T-follow-child")
        );
    }

    #[test]
    fn unsupported_runtime_failure_version_is_an_integrity_failure() {
        let envelope = canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            json!({
                "kind": "runtime_failure",
                "version": 99,
                "code": "provider_protocol_error",
                "origin": "platform",
                "summary": "future contract",
                "diagnostic_locator": {
                    "thread_id": "T-future",
                    "event_type": "thread_failed"
                },
                "retryable": true
            }),
        );
        let classified = classify_follow_envelope_for_item(envelope, "directive:test/child")
            .expect("structurally canonical outer follow envelope");
        let failure = expect_action_failure(classified.outcome);
        assert!(failure.integrity);
        assert!(!failure.retryable);
        assert!(
            failure
                .diagnostic
                .contains("unsupported runtime failure version 99")
        );
    }

    #[test]
    fn unrelated_versioned_failure_payload_is_not_a_runtime_failure_contract() {
        let envelope = canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            json!({
                "version": 1,
                "code": "runtime_native_failure",
                "summary": "typed-looking but undiscriminated",
                "diagnostic_locator": {
                    "thread_id": "T-follow-child",
                    "event_type": "thread_failed"
                },
                "retryable": true,
                "error": "runtime-native failure"
            }),
        );
        let classified = classify_follow_envelope_for_item(envelope, "directive:test/child")
            .expect("canonical follow envelope");
        let failure = expect_action_failure(classified.outcome);
        assert!(!failure.integrity);
        assert!(failure.diagnostic.contains("runtime-native failure"));
    }

    #[test]
    fn graph_follow_fanout_consumes_daemon_projected_items_in_order() {
        let graph_authored = json!({"child_ran": "graph"});
        let graph_shaped_directive_result =
            completed_graph_result(json!({"child_ran": "directive"}));
        let wrapper = json!({
            "fanout": true,
            "expected": 2,
            "failed": 0,
            "statuses": [FanoutItemStatus::Completed, FanoutItemStatus::Completed],
            "items": [
                canonical_follow_envelope(
                    true,
                    RuntimeResultStatus::Completed,
                    graph_authored.clone(),
                ),
                canonical_follow_envelope(
                    true,
                    RuntimeResultStatus::Completed,
                    graph_shaped_directive_result.clone(),
                ),
            ],
        });
        let item_refs = vec![
            "graph:test/child".to_string(),
            "directive:test/child".to_string(),
        ];
        let classified = classify_follow_fanout_envelope(wrapper, &item_refs)
            .expect("canonical mixed-kind fanout envelope");
        let mut items = classified.items.into_iter();

        assert_eq!(
            expect_success(items.next().expect("graph item").outcome),
            graph_authored
        );
        assert_eq!(
            expect_success(items.next().expect("directive item").outcome),
            graph_shaped_directive_result
        );
    }

    #[test]
    fn graph_projection_rejects_malformed_graph_result_as_integrity_failure() {
        let native_envelope = canonical_native_envelope(
            true,
            RuntimeResultStatus::Completed,
            json!({"child_ran": "missing graph result contract"}),
        );
        let failure = expect_action_failure(classify_envelope_for_item(
            native_envelope,
            "graph:test/child",
        ));
        assert!(failure.integrity);
        assert!(failure.diagnostic.contains("malformed GraphResult"));

        // Follow persistence applies this same kind-owned projection before
        // constructing the compact action-result envelope; the resumed runtime
        // therefore never reparses a complete GraphResult.
    }

    #[test]
    fn graph_item_requires_native_envelope_and_graph_definition_ref() {
        for bare in [
            json!("bare"),
            json!({"child_ran": true}),
            json!({
                "outcome_code": null,
                "result": {"products": []},
                "error": null,
                "artifacts": [],
            }),
        ] {
            let failure =
                expect_action_failure(classify_envelope_for_item(bare, "graph:test/child"));
            assert!(failure.integrity);
            assert!(failure.diagnostic.contains("required runtime envelope"));
        }

        let mut wrong_kind = completed_graph_result(json!({"child_ran": true}));
        wrong_kind["definition_ref"] = json!("directive:test/child");
        let failure = expect_action_failure(classify_envelope_for_item(
            canonical_native_envelope(true, RuntimeResultStatus::Completed, wrong_kind),
            "graph:test/child",
        ));
        assert!(failure.integrity);
        assert!(failure.diagnostic.contains("non-graph definition_ref"));
    }

    #[test]
    fn classify_subprocess_success_exposes_inner_result() {
        // A clean subprocess exit (`outcome_code: exit:0`) peels to the
        // bare tool output so `${result.msg}` works.
        let envelope = json!({
            "outcome_code": "exit:0",
            "result": {"msg": "hello"},
            "error": null,
            "artifacts": []
        });
        assert_eq!(classify_success(envelope), json!({"msg": "hello"}));
    }

    #[test]
    fn classify_native_runtime_success_exposes_inner_result() {
        // `{success, status, result, outputs, warnings}` — graph→graph or
        // graph→directive dispatch. Success peels to the inner result.
        let envelope = json!({
            "success": true,
            "status": "completed",
            "result": {"state": {"x": 1}},
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert_eq!(classify_success(envelope), json!({"state": {"x": 1}}));
    }

    #[test]
    fn classify_native_runtime_success_with_outputs_exposes_outputs() {
        // A directive return: inner `result` is the synthetic sentinel and
        // the payload is in `outputs`. The graph-visible value must wrap
        // both so `${result.outputs.recommendations}` resolves to an array.
        let envelope = json!({
            "success": true,
            "status": "completed",
            "result": "directive_return",
            "outputs": {"recommendations": ["a", "b"], "abstractions": {"k": 1}},
            "warnings": [],
            "cost": null,
        });
        assert_eq!(
            classify_success(envelope),
            json!({
                "result": "directive_return",
                "outputs": {"recommendations": ["a", "b"], "abstractions": {"k": 1}}
            })
        );
    }

    #[test]
    fn classify_native_runtime_success_without_outputs_preserves_inner_result() {
        // No `outputs` (null) → bare inner result, unchanged shape, so
        // existing `${result.state}` graph→graph call sites keep working.
        let envelope = json!({
            "success": true,
            "status": "completed",
            "result": {"state": {"x": 1}},
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert_eq!(classify_success(envelope), json!({"state": {"x": 1}}));
    }

    #[test]
    fn classify_native_runtime_parses_cost() {
        // A native child reporting `cost` exposes it as typed RuntimeCost
        // for graph accounting; the result is still the bare inner value.
        let envelope = json!({
            "success": true,
            "status": "completed",
            "result": "directive_return",
            "outputs": {"x": 1},
            "cost": {"input_tokens": 120, "output_tokens": 45, "total_usd": "0.0012"},
            "warnings": []
        });
        let success = expect_action_success(classify_envelope(envelope));
        let cost = success.cost.expect("cost should be parsed");
        assert_eq!(cost.input_tokens, 120);
        assert_eq!(cost.output_tokens, 45);
        assert_eq!(
            cost.total_usd,
            ryeos_runtime::envelope::UsdNanos::parse_canonical("0.0012").unwrap()
        );
    }

    #[test]
    fn classify_native_runtime_rejects_malformed_or_invalid_cost() {
        for cost in [
            json!({"input_tokens": 1, "total_usd": "0.01"}),
            // Lossy JSON-number money is rejected at decode.
            json!({"input_tokens": 1, "output_tokens": 2, "total_usd": 0.01}),
            json!({"input_tokens": 1, "output_tokens": 2, "total_usd": "-0.01"}),
            json!({
                "input_tokens": 1,
                "output_tokens": 2,
                "total_usd": "0.01",
                "basis": "estimated",
            }),
        ] {
            let envelope = json!({
                "success": true,
                "status": "completed",
                "result": "directive_return",
                "outputs": {"x": 1},
                "cost": cost,
                "warnings": [],
            });
            let failure = expect_action_failure(classify_envelope(envelope));
            assert!(failure.diagnostic.contains("cost"));
            assert!(failure.cost.is_none());
        }
    }

    #[test]
    fn classify_native_markers_never_fall_through_as_bare_success() {
        for malformed in [
            json!({"success": false, "status": "failed", "result": null}),
            json!({"success": true}),
            json!({"status": "completed", "result": null}),
            json!({
                "success": true,
                "status": "completed",
                "result": null,
                "outputs": null,
                "warnings": [],
            }),
        ] {
            let failure = expect_action_failure(classify_envelope(malformed));
            assert!(
                failure
                    .diagnostic
                    .contains("malformed native runtime envelope")
            );
        }
    }

    #[test]
    fn classify_native_runtime_success_without_cost_is_none() {
        let envelope = json!({
            "success": true,
            "status": "completed",
            "result": {"state": {"x": 1}},
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert!(
            expect_action_success(classify_envelope(envelope))
                .cost
                .is_none()
        );
    }

    #[test]
    fn classify_native_runtime_success_with_empty_outputs_preserves_inner_result() {
        // A directive with NO declared outputs emits `outputs: {}`. That
        // must NOT wrap the result — `${result.foo}` has to keep working,
        // not silently become `${result.result.foo}`.
        let envelope = json!({
            "success": true,
            "status": "completed",
            "result": {"foo": 1},
            "outputs": {},
            "warnings": [],
            "cost": null,
        });
        assert_eq!(classify_success(envelope), json!({"foo": 1}));
    }

    #[test]
    fn classify_native_runtime_failure_preserves_cost() {
        // A failed LLM directive can burn tokens and still return
        // `success:false` with non-null `cost` — accounting must keep it.
        let envelope = json!({
            "success": false,
            "status": "failed",
            "result": {"error": "model refused"},
            "outputs": null,
            "cost": {"input_tokens": 80, "output_tokens": 0, "total_usd": "0.0008"},
            "warnings": []
        });
        let failure = expect_action_failure(classify_envelope(envelope));
        assert!(failure.diagnostic.contains("model refused"));
        let cost = failure.cost.expect("failed child cost should be preserved");
        assert_eq!(cost.input_tokens, 80);
    }

    #[test]
    fn classify_subprocess_failure_has_no_cost() {
        let envelope = json!({
            "outcome_code": "exit:1",
            "result": null,
            "error": {"exit_code": 1, "stderr": "boom"},
            "artifacts": []
        });
        assert!(
            expect_action_failure(classify_envelope(envelope))
                .cost
                .is_none()
        );
    }

    #[test]
    fn classify_subprocess_failure_surfaces_diagnostic_not_null() {
        // P0 regression guard: a non-zero subprocess exit must NOT
        // collapse to a `null` success — it must classify as a failure
        // carrying the exit code and stderr excerpt.
        let envelope = json!({
            "outcome_code": "exit:1",
            "result": null,
            "error": {"exit_code": 1, "stdout": "", "stderr": "Traceback: boom"},
            "artifacts": []
        });
        let diagnostic = classify_failure(envelope);
        assert!(diagnostic.contains("exit:1"), "got: {diagnostic}");
        assert!(diagnostic.contains("boom"), "got: {diagnostic}");
    }

    #[test]
    fn classify_subprocess_failure_keeps_the_stderr_tail() {
        // A long traceback's cause is its LAST lines — the diagnostic must
        // keep the tail, not the head, or every autopsy loses the exception.
        let noise = "frame line\n".repeat(200);
        let envelope = json!({
            "outcome_code": "exit:1",
            "result": null,
            "error": {"exit_code": 1, "stderr": format!("{noise}ValueError: the actual cause")},
            "artifacts": []
        });
        let diagnostic = classify_failure(envelope);
        assert!(
            diagnostic.contains("ValueError: the actual cause"),
            "tail must survive: {diagnostic}"
        );
        assert!(diagnostic.contains("[truncated"), "{diagnostic}");
    }

    #[test]
    fn classify_subprocess_failure_with_error_payload_and_zero_code() {
        // A non-null `error` payload marks failure even if outcome_code
        // looks benign.
        let envelope = json!({
            "outcome_code": "exit:0",
            "result": null,
            "error": {"exit_code": 0, "stderr": "late failure"},
            "artifacts": []
        });
        assert!(classify_failure(envelope).contains("late failure"));
    }

    #[test]
    fn classify_subprocess_marker_rejects_partial_or_unknown_shapes() {
        for malformed in [
            json!({"outcome_code": "exit:0"}),
            json!({
                "outcome_code": null,
                "result": null,
                "error": null,
                "artifacts": [],
                "legacy": true,
            }),
        ] {
            let diagnostic = classify_failure(malformed);
            assert!(
                diagnostic.contains("malformed subprocess result envelope"),
                "{diagnostic}"
            );
        }
    }

    #[test]
    fn classify_native_runtime_failure_surfaces_status() {
        let envelope = json!({
            "success": false,
            "status": "failed",
            "result": null,
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert!(classify_failure(envelope).contains("failed"));
    }

    #[test]
    fn classify_native_runtime_failure_surfaces_structured_child_error() {
        // graph→graph: the child returns a structured GraphResult under
        // `result`; the parent diagnostic must dig out `result.error`
        // rather than collapsing to just the status.
        let envelope = json!({
            "success": false,
            "status": "failed",
            "result": {"error": "child graph failed: boom", "status": "error"},
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert!(classify_failure(envelope).contains("boom"));
    }

    #[test]
    fn classify_native_runtime_failure_rejects_unsupported_failure_version() {
        let envelope = json!({
            "success": false,
            "status": "failed",
            "result": {
                "kind": "runtime_failure",
                "version": 99,
                "code": "provider_protocol_error",
                "origin": "platform",
                "summary": "future contract",
                "diagnostic_locator": {
                    "thread_id": "T-native-child",
                    "event_type": "thread_failed"
                },
                "retryable": true
            },
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        let failure = expect_action_failure(classify_envelope(envelope));
        assert!(failure.integrity);
        assert!(!failure.retryable);
        assert!(
            failure
                .diagnostic
                .contains("unsupported runtime failure version 99")
        );
    }

    #[test]
    fn classify_native_runtime_failure_bounds_unstructured_inline_diagnostic_at_new_limit() {
        let marker = "precise-original-failure";
        let envelope = json!({
            "success": false,
            "status": "failed",
            "result": {"error": format!("{}{}", "context ".repeat(700), marker)},
            "outputs": null,
            "warnings": [],
            "cost": null,
        });

        let diagnostic = classify_failure(envelope);
        assert!(!diagnostic.contains(marker));
        assert!(diagnostic.contains("[truncated]"));
    }

    #[test]
    fn classify_native_runtime_rejects_unknown_or_contradictory_status() {
        let unknown = json!({
            "success": false,
            "status": "error",
            "result": {"error": "unknown status"},
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert!(classify_failure(unknown).contains("unknown variant"));

        let contradictory = json!({
            "success": true,
            "status": "failed",
            "result": null,
            "outputs": null,
            "warnings": [],
            "cost": null,
        });
        assert!(classify_failure(contradictory).contains("contradicts terminal status"));
    }

    #[test]
    fn malformed_native_cost_is_an_integrity_failure() {
        let failure = expect_action_failure(classify_envelope(json!({
            "success": true,
            "status": "completed",
            "result": null,
            "outputs": null,
            "warnings": [],
            "cost": {
                "input_tokens": i64::MAX as u64 + 1,
                "output_tokens": 0,
                "total_usd": "0"
            }
        })));

        assert!(failure.integrity);
        assert!(failure.diagnostic.contains("invalid cost"));
    }

    #[test]
    fn classify_follow_envelope_preserves_typed_terminal_outcome() {
        let classified = classify_follow_envelope(canonical_follow_envelope(
            true,
            RuntimeResultStatus::Completed,
            json!({"answer": 42}),
        ))
        .expect("canonical follow envelope");
        assert_eq!(classified.fanout_status(), FanoutItemStatus::Completed);
        assert_eq!(expect_success(classified.outcome), json!({"answer": 42}));
    }

    fn worker_follow_value(status: &str, outcome_kind: &str, result: Value) -> Value {
        json!({
            "child_thread_id": "T-follow-child",
            "status": status,
            "outcome_kind": outcome_kind,
            "result": result,
            "cost": null,
        })
    }

    #[test]
    fn a_failed_worker_follow_exposes_its_structured_outcome() {
        for kind in [
            "deadline",
            "budget",
            "approval_required",
            "outcome_unknown",
            "worker_failure",
            "cancelled",
            "failed",
        ] {
            let value = worker_follow_value("cancelled", kind, json!({"turn_id": "t1"}));
            let classified = classify_follow_envelope(canonical_follow_envelope(
                false,
                RuntimeResultStatus::Cancelled,
                value.clone(),
            ))
            .expect("canonical failed worker follow envelope");
            assert_eq!(classified.fanout_status(), FanoutItemStatus::Failed);
            let failure = expect_action_failure(classified.outcome);
            assert_eq!(failure.outcome, Some(value), "{kind}");
            assert_eq!(failure.child_thread_id.as_deref(), Some("T-follow-child"));
        }
    }

    #[test]
    fn a_child_stopped_by_the_run_deadline_exposes_a_deadline_outcome() {
        let stopped = json!({"outcome": "deadline", "phase": "hard_stop"});
        let classified = classify_follow_envelope(canonical_follow_envelope(
            false,
            RuntimeResultStatus::TimedOut,
            stopped.clone(),
        ))
        .expect("canonical timed-out follow envelope");
        let outcome = expect_action_failure(classified.outcome)
            .outcome
            .expect("a deadline outcome record");
        assert_eq!(outcome["outcome_kind"], "deadline");
        assert_eq!(outcome["status"], "timed_out");
        assert_eq!(outcome["child_thread_id"], "T-follow-child");
        assert_eq!(outcome["result"], stopped);

        // Other failures without a classification still report none.
        let failed = classify_follow_envelope(canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            json!("boom"),
        ))
        .expect("canonical failed follow envelope");
        assert!(expect_action_failure(failed.outcome).outcome.is_none());
    }

    fn structured_failure_value(code: &str) -> Value {
        structured_failure_with_origin(code, "platform")
    }

    fn structured_failure_with_origin(code: &str, origin: &str) -> Value {
        json!({
            "kind": ryeos_runtime::RUNTIME_FAILURE_KIND,
            "version": ryeos_runtime::RUNTIME_FAILURE_VERSION,
            "code": code,
            "origin": origin,
            "summary": "the provider refused the request",
            "diagnostic_locator": {
                "thread_id": "T-follow-child",
                "event_type": "thread_failed",
            },
            "retryable": false,
        })
    }

    #[test]
    fn a_child_failing_with_a_structured_failure_exposes_its_failure_code() {
        let result = structured_failure_value("provider_context_length_exceeded");
        let classified = classify_follow_envelope(canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            result.clone(),
        ))
        .expect("canonical failed follow envelope");
        let outcome = expect_action_failure(classified.outcome)
            .outcome
            .expect("a failure-code outcome record");
        assert_eq!(outcome["outcome_kind"], "failed");
        assert_eq!(outcome["failure_code"], "provider_context_length_exceeded");
        assert_eq!(outcome["failure_origin"], "platform");
        assert_eq!(outcome["status"], "failed");
        assert_eq!(outcome["child_thread_id"], "T-follow-child");
        assert_eq!(outcome["result"], result);
    }

    #[test]
    fn an_author_failure_with_a_platform_looking_code_is_told_apart_by_its_origin() {
        let platform = structured_failure_value("depth_limit_exceeded");
        let author = structured_failure_with_origin("depth_limit_exceeded", "author");
        let outcome_of = |result: Value| {
            let classified = classify_follow_envelope(canonical_follow_envelope(
                false,
                RuntimeResultStatus::Failed,
                result,
            ))
            .expect("canonical failed follow envelope");
            expect_action_failure(classified.outcome)
                .outcome
                .expect("a failure-code outcome record")
        };
        let platform = outcome_of(platform);
        let author = outcome_of(author);
        assert_eq!(platform["failure_code"], author["failure_code"]);
        assert_eq!(platform["failure_origin"], "platform");
        assert_eq!(author["failure_origin"], "author");
    }

    #[test]
    fn a_version_one_failure_without_an_origin_is_refused() {
        let mut v1 = structured_failure_value("provider_context_length_exceeded");
        v1["version"] = json!(1);
        v1.as_object_mut().unwrap().remove("origin");
        assert!(runtime_failure_contract_error(&v1).is_some());
        assert!(parse_runtime_failure(&v1).is_none());
    }

    #[test]
    fn worker_and_deadline_outcomes_keep_their_shapes_over_a_failure_code() {
        // A worker outcome record is surfaced whole, as before.
        let worker = json!({"outcome_kind": "worker_failure", "child_thread_id": "T-follow-child"});
        let classified = classify_follow_envelope(canonical_follow_envelope(
            false,
            RuntimeResultStatus::Failed,
            worker.clone(),
        ))
        .expect("canonical failed follow envelope");
        assert_eq!(
            expect_action_failure(classified.outcome).outcome,
            Some(worker)
        );
        // A deadline stop keeps its classification even with a failure value.
        let classified = classify_follow_envelope(canonical_follow_envelope(
            false,
            RuntimeResultStatus::TimedOut,
            structured_failure_value("some_code"),
        ))
        .expect("canonical timed-out follow envelope");
        let outcome = expect_action_failure(classified.outcome)
            .outcome
            .expect("a deadline outcome record");
        assert_eq!(outcome["outcome_kind"], "deadline");
        assert!(outcome.get("failure_code").is_none());
    }

    #[test]
    fn a_failure_without_an_outcome_classification_reports_no_outcome() {
        for result in [
            json!("unstructured child failure"),
            json!({"outcome_kind": 3, "child_thread_id": "T-follow-child"}),
            json!({"outcome_kind": "failed"}),
        ] {
            let classified = classify_follow_envelope(canonical_follow_envelope(
                false,
                RuntimeResultStatus::Failed,
                result,
            ))
            .expect("canonical failed follow envelope");
            assert!(expect_action_failure(classified.outcome).outcome.is_none());
        }
    }

    #[test]
    fn a_completed_worker_follow_assigns_its_whole_value() {
        let value = worker_follow_value(
            "completed",
            "completed",
            json!({"result": {"text": "done", "truncated": false}}),
        );
        let classified = classify_follow_envelope(canonical_follow_envelope(
            true,
            RuntimeResultStatus::Completed,
            value.clone(),
        ))
        .expect("canonical completed worker follow envelope");
        assert_eq!(expect_success(classified.outcome), value);
    }

    #[test]
    fn classify_follow_envelope_rejects_bare_or_partial_values() {
        for malformed in [
            json!({"answer": 42}),
            json!({
                "success": true,
                "status": RuntimeResultStatus::Completed,
                "result": 42,
            }),
        ] {
            let error = classify_follow_envelope(malformed).unwrap_err();
            assert!(
                error.contains("malformed follow result envelope"),
                "{error}"
            );
        }
    }

    #[test]
    fn classify_follow_envelope_rejects_unknown_status_and_fields() {
        let unknown_status = json!({
            "projection": ryeos_runtime::envelope::FOLLOW_ACTION_RESULT_PROJECTION,
            "success": false,
            "child_thread_id": "T-follow-child",
            "status": "error",
            "result": null,
            "cost": null,
        });
        assert!(
            classify_follow_envelope(unknown_status)
                .unwrap_err()
                .contains("unknown variant")
        );

        let mut unknown_field =
            canonical_follow_envelope(true, RuntimeResultStatus::Completed, json!(42));
        unknown_field["legacy_outcome"] = json!("success");
        assert!(
            classify_follow_envelope(unknown_field)
                .unwrap_err()
                .contains("unknown field")
        );
    }

    #[test]
    fn classify_follow_envelope_rejects_status_outcome_contradictions() {
        for malformed in [
            canonical_follow_envelope(true, RuntimeResultStatus::Failed, Value::Null),
            canonical_follow_envelope(false, RuntimeResultStatus::Completed, Value::Null),
        ] {
            let error = classify_follow_envelope(malformed).unwrap_err();
            assert!(error.contains("contradicts terminal status"), "{error}");
        }
    }

    #[test]
    fn classify_follow_envelope_requires_nonempty_child_thread_id() {
        let mut missing =
            canonical_follow_envelope(true, RuntimeResultStatus::Completed, json!(42));
        missing
            .as_object_mut()
            .expect("test envelope object")
            .remove("child_thread_id");
        let error = classify_follow_envelope(missing).unwrap_err();
        assert!(error.contains("missing field `child_thread_id`"), "{error}");

        let mut empty = canonical_follow_envelope(true, RuntimeResultStatus::Completed, json!(42));
        empty["child_thread_id"] = json!("   ");
        let error = classify_follow_envelope(empty).unwrap_err();
        assert!(error.contains("runtime thread_id is invalid"), "{error}");
    }

    #[test]
    fn classify_follow_envelope_rejects_intermediate_continued_status() {
        let error = classify_follow_envelope(canonical_follow_envelope(
            false,
            RuntimeResultStatus::Continued,
            Value::Null,
        ))
        .unwrap_err();
        assert!(
            error.contains("intermediate child-chain handoff"),
            "{error}"
        );
    }

    #[test]
    fn classify_follow_envelope_rejects_invalid_cost() {
        let mut envelope =
            canonical_follow_envelope(true, RuntimeResultStatus::Completed, json!({"answer": 42}));
        envelope["cost"] = json!({
            "input_tokens": 1,
            "output_tokens": 2,
            "total_usd": "-0.01",
        });

        let error = classify_follow_envelope(envelope).unwrap_err();
        assert!(error.contains("not canonical"), "{error}");
    }

    #[test]
    fn classify_leaves_bare_tool_output_alone() {
        // A tool that prints `{"msg": "hello"}` directly (no envelope)
        // is a success with no peeling — there's no `result` key.
        let bare = json!({"msg": "hello"});
        assert_eq!(classify_success(bare.clone()), bare);
    }

    #[test]
    fn classify_leaves_continuation_id_alone() {
        let cont = json!({"continuation_id": "cont-abc"});
        assert_eq!(classify_success(cont.clone()), cont);
    }

    #[test]
    fn classify_leaves_innocent_result_key_alone() {
        // A tool that legitimately prints `{"result": ...}` without any
        // envelope marker (no outcome_code, no success/status) is bare
        // data — not unwrapped.
        let bare = json!({"result": "not an envelope"});
        assert_eq!(classify_success(bare.clone()), bare);
    }

    #[test]
    fn classify_does_not_unwrap_on_error_key_alone() {
        // `error` alone is NOT an envelope discriminator — a bare tool
        // returning `{result, error: null}` must pass through untouched.
        let bare = json!({"result": {"v": 1}, "error": null});
        assert_eq!(classify_success(bare.clone()), bare);
    }

    #[test]
    fn classify_handles_non_object_values() {
        assert_eq!(classify_success(json!(null)), json!(null));
        assert_eq!(classify_success(json!("string")), json!("string"));
        assert_eq!(classify_success(json!([1, 2, 3])), json!([1, 2, 3]));
    }

    #[test]
    fn classify_subprocess_success_with_null_inner_result() {
        // Clean exit, no stdout — success carrying a `null` result (the
        // tool genuinely produced nothing), NOT a failure.
        let envelope = json!({
            "outcome_code": "exit:0",
            "result": null,
            "error": null,
            "artifacts": []
        });
        assert_eq!(classify_success(envelope), json!(null));
    }

    #[test]
    fn classify_completed_thread_envelope_is_success() {
        // The real graph→tool callback success shape: a completed thread
        // nulls `outcome_code` (only failures carry exit:<n>/timeout), and
        // `error` is null. This MUST classify as success — `error` is the
        // discriminator, not `outcome_code`. (Regression: requiring
        // `outcome_code == "exit:0"` here broke every graph→tool dispatch.)
        let envelope = json!({
            "outcome_code": null,
            "result": {"ok": true, "n": 7},
            "error": null,
            "artifacts": []
        });
        assert_eq!(classify_success(envelope), json!({"ok": true, "n": 7}));
    }
}
