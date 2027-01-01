//! The recorded facts of a thread stop: who asked and why, from when the
//! thread admitted no new work, whether it showed it saw the stop, how it
//! ended, and which effects it left with an unknown outcome. Each fact is a
//! daemon-authored thread event; the `thread_runtime` stop columns stay the
//! merged view the admission checks read.
use super::*;

/// Most bytes of the free-text reason one stop request may carry.
pub const MAX_STOP_REASON_BYTES: usize = 512;

/// Unresolved effects read and written per page at a stopped thread's
/// termination.
pub const STOP_EFFECT_PAGE: usize = 256;

/// Most unresolved effects recorded for one termination. A gather that finds
/// more records one truncation fact after the last one it wrote.
pub const MAX_STOP_EFFECTS: usize = 1024;

/// The kill method recorded for a stopped thread that had no process to stop.
pub const STOP_KILL_NO_PROCESS: &str = "no_process";

/// The kill method recorded when this daemon did not carry out the stop's
/// process kill itself (it restarted since, or the stop came from a path that
/// signals no process).
pub const STOP_KILL_UNOBSERVED: &str = "unobserved";

/// Most bytes of a runtime's `thread_stop_observed` payload.
pub const MAX_STOP_OBSERVED_PAYLOAD_BYTES: usize = 1024;

/// Most bytes of a `tool_call_result` payload admitted after a stop.
pub const MAX_LATE_TOOL_RESULT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Subsystem name of a tool call left open at a stop.
pub const STOP_EFFECT_TOOL_CALL: &str = "tool_call";

/// Subsystem name of an approval delivery left unsettled at a stop.
pub const STOP_EFFECT_APPROVAL_DELIVERY: &str = "approval_delivery";

/// Most stop-fact events of one type read back when checking a bound.
const STOP_FACT_READ_LIMIT: usize = MAX_STOP_EFFECTS + 8;

/// Byte budget of one stop-fact read-back page.
const STOP_FACT_READ_BYTES: usize = 4 * 1024 * 1024;

/// Who asked for a stop. Taken from authentication only, never from request
/// input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopRequester {
    /// The authenticated caller's principal.
    Principal(String),
    /// The thread whose stop or end this stop follows from.
    Thread(String),
    /// The node itself, for its own acts: a grant revoke or narrowing it
    /// carries out, a recovery path or a request whose owner went away.
    Node(String),
}

impl StopRequester {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Principal(_) => "principal",
            Self::Thread(_) => "thread",
            Self::Node(_) => "node",
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Principal(id) | Self::Thread(id) | Self::Node(id) => id,
        }
    }

    fn to_value(&self) -> Value {
        json!({ "kind": self.kind(), "id": self.id() })
    }
}

/// Why a stop was written, as its request fact names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRequestOrigin {
    /// A caller's own cancel or kill of the thread.
    Explicit,
    /// A stop carried to a descendant of a stopped thread.
    Cascade,
    /// A child born under a parent that was already stopped or had ended
    /// takes its parent's stop at birth.
    Inherited,
    /// The session that spawned the thread ended.
    ParentEnd,
    /// The node revoked the grant the thread ran under.
    GrantRevoked,
    /// The node stopped the run at once because its owner's grant narrowed.
    GrantNarrowed,
    /// Another node decision: recovery, or a request whose owner went away.
    NodeAction,
}

impl StopRequestOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Cascade => "cascade",
            Self::Inherited => "inherited",
            Self::ParentEnd => "parent_end",
            Self::GrantRevoked => "grant_revoked",
            Self::GrantNarrowed => "grant_narrowed",
            Self::NodeAction => "node_action",
        }
    }

    /// The provenance kept in `thread_runtime.stop_origin`, which tells only a
    /// parent-end stop apart.
    pub fn stored(self) -> StopOrigin {
        match self {
            Self::ParentEnd => StopOrigin::ParentEnd,
            Self::Explicit
            | Self::Cascade
            | Self::Inherited
            | Self::GrantRevoked
            | Self::GrantNarrowed
            | Self::NodeAction => StopOrigin::Explicit,
        }
    }
}

/// One stop request: what is asked, why, by whom, and an optional reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopRequest {
    pub intent: StopIntent,
    pub origin: StopRequestOrigin,
    pub requested_by: StopRequester,
    pub reason: Option<String>,
}

impl StopRequest {
    pub fn new(intent: StopIntent, origin: StopRequestOrigin, requested_by: StopRequester) -> Self {
        Self {
            intent,
            origin,
            requested_by,
            reason: None,
        }
    }

    pub fn with_reason(mut self, reason: Option<String>) -> Self {
        self.reason = reason;
        self
    }

    /// The same request for another intent, as a cascade or a forced stop
    /// asks it.
    pub fn with_intent(&self, intent: StopIntent) -> Self {
        Self {
            intent,
            ..self.clone()
        }
    }

    /// Refuse a reason beyond [`MAX_STOP_REASON_BYTES`], an empty one, one
    /// holding a control character, and an empty requester.
    pub fn validate(&self) -> Result<()> {
        if self.requested_by.id().is_empty() {
            bail!("a stop request names no requester");
        }
        if let Some(reason) = self.reason.as_deref() {
            if reason.trim().is_empty() {
                bail!("a stop reason must not be empty");
            }
            if reason.len() > MAX_STOP_REASON_BYTES {
                bail!("a stop reason exceeds {MAX_STOP_REASON_BYTES} bytes");
            }
            if reason.chars().any(char::is_control) {
                bail!("a stop reason must not hold control characters");
            }
        }
        Ok(())
    }

    fn payload(&self) -> Value {
        let mut payload = json!({
            "intent": self.intent.as_str(),
            "origin": self.origin.as_str(),
            "requested_by": self.requested_by.to_value(),
        });
        if let Some(reason) = self.reason.as_deref() {
            payload["reason"] = Value::String(reason.to_owned());
        }
        payload
    }
}

/// Where this daemon's kill of a stopped thread stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopKillState {
    /// A kill is under way; the termination waits for its method.
    InFlight,
    /// The kill returned this method.
    Method(String),
}

/// Who showed a stopped thread saw its stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopAckSource {
    /// The runtime appended `thread_stop_observed`.
    Runtime,
    /// The graph runtime claimed the stop command.
    CommandClaim,
    /// The hosted session answered the cancel frame.
    SessionCancel,
}

impl StopAckSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::CommandClaim => "command_claim",
            Self::SessionCancel => "session_cancel",
        }
    }
}

/// The node itself as a stop's requester, named by its signing principal.
pub(super) fn node_requester(g: &Inner) -> StopRequester {
    StopRequester::Node(format!("fp:{}", g.signer.fingerprint()))
}

fn fact(event_type: &str, payload: Value) -> NewEventRecord {
    NewEventRecord {
        event_type: event_type.to_owned(),
        storage_class: "indexed".to_owned(),
        payload,
    }
}

/// The stop facts of one type the thread holds, oldest first, read under the
/// store lock.
fn stop_fact_rows(
    g: &Inner,
    chain_root_id: &str,
    thread_id: &str,
    event_type: &str,
) -> Result<Vec<PersistedEventRecord>> {
    let types = [event_type.to_owned()];
    let page = queries::replay_events_of_types_bounded(
        g.state_db.projection(),
        chain_root_id,
        Some(thread_id),
        None,
        STOP_FACT_READ_LIMIT,
        STOP_FACT_READ_BYTES,
        Some(&types[..]),
    )?;
    page.rows
        .into_iter()
        .map(persisted_event_from_projection_row)
        .collect()
}

fn has_stop_fact(g: &Inner, thread_id: &str, event_type: &str) -> Result<bool> {
    Ok(!queries::thread_events_by_type(g.state_db.projection(), thread_id, event_type)?.is_empty())
}

/// Whether the thread is inside its stop window: its fence is recorded and
/// its termination is not.
pub(super) fn inside_stop_window(g: &Inner, thread_id: &str) -> Result<bool> {
    Ok(
        has_stop_fact(g, thread_id, ryeos_state::event_types::THREAD_STOP_FENCED)?
            && !has_stop_fact(
                g,
                thread_id,
                ryeos_state::event_types::THREAD_STOP_TERMINATED,
            )?,
    )
}

fn tool_call_operation_id(payload: &Value) -> Option<&str> {
    payload
        .get("operation_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

fn payload_bytes(payload: &Value) -> Result<usize> {
    Ok(serde_json::to_vec(payload)?.len())
}

/// What the stop window admits of one runtime batch, if anything.
pub(super) struct StopWindowAdmission {
    /// The batch carries the runtime's `thread_stop_observed`, which the
    /// daemon answers with an acknowledgement.
    pub observed: bool,
}

/// Decide whether a runtime batch for a stopped thread is admitted. A batch
/// is admitted only whole, only inside the stop window, and only when every
/// event is either the thread's one `thread_stop_observed` or the one
/// `tool_call_result` of a call with a recorded start and no result. Each is
/// size-bounded. Anything else returns `None` and the batch is dropped, as
/// every runtime append after a stop was before.
pub(super) fn admit_after_stop(
    g: &Inner,
    thread_id: &str,
    events: &[NewEventRecord],
) -> Result<Option<StopWindowAdmission>> {
    if events.is_empty() || !inside_stop_window(g, thread_id)? {
        return Ok(None);
    }
    let mut observed = false;
    let mut results = BTreeSet::new();
    for event in events {
        match event.event_type.as_str() {
            ryeos_state::event_types::THREAD_STOP_OBSERVED => {
                if observed
                    || payload_bytes(&event.payload)? > MAX_STOP_OBSERVED_PAYLOAD_BYTES
                    || has_stop_fact(g, thread_id, ryeos_state::event_types::THREAD_STOP_OBSERVED)?
                {
                    return Ok(None);
                }
                observed = true;
            }
            ryeos_state::event_types::TOOL_CALL_RESULT => {
                let Some(operation_id) = tool_call_operation_id(&event.payload) else {
                    return Ok(None);
                };
                if payload_bytes(&event.payload)? > MAX_LATE_TOOL_RESULT_PAYLOAD_BYTES
                    || !results.insert(operation_id.to_owned())
                {
                    return Ok(None);
                }
                let projection = g.state_db.projection();
                let started = !queries::thread_events_by_type_operation_id(
                    projection,
                    thread_id,
                    ryeos_state::event_types::TOOL_CALL_START,
                    operation_id,
                )?
                .is_empty();
                let finished = !queries::thread_events_by_type_operation_id(
                    projection,
                    thread_id,
                    ryeos_state::event_types::TOOL_CALL_RESULT,
                    operation_id,
                )?
                .is_empty();
                if !started || finished {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        }
        if event.storage_class != "indexed" {
            return Ok(None);
        }
    }
    Ok(Some(StopWindowAdmission { observed }))
}

fn unresolved_effect(subsystem: &str, record_id: &str, kind: &str) -> NewEventRecord {
    fact(
        ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
        json!({ "subsystem": subsystem, "record_id": record_id, "kind": kind }),
    )
}

/// Gather, page by page, every effect of the thread whose outcome is unknown:
/// open tool calls first, then the runtime subsystems' records, one
/// `thread_effect_unresolved` per effect naming the record by id. At most
/// [`MAX_STOP_EFFECTS`] are gathered; a gather that finds more ends with one
/// truncation fact naming the last record it kept.
fn gather_unresolved_effects(g: &Inner, thread_id: &str) -> Result<Vec<NewEventRecord>> {
    let mut facts = Vec::new();
    let mut last_kept = format!("{STOP_EFFECT_TOOL_CALL}:");
    let mut truncated = false;

    let mut after: Option<String> = None;
    loop {
        let limit = STOP_EFFECT_PAGE.min(MAX_STOP_EFFECTS - facts.len() + 1);
        let page = queries::open_tool_call_operations(
            g.state_db.projection(),
            thread_id,
            after.as_deref(),
            limit,
        )?;
        for operation_id in &page {
            if facts.len() == MAX_STOP_EFFECTS {
                truncated = true;
                break;
            }
            facts.push(unresolved_effect(
                STOP_EFFECT_TOOL_CALL,
                operation_id,
                "open_call",
            ));
            last_kept = format!("{STOP_EFFECT_TOOL_CALL}:{operation_id}");
        }
        if truncated || page.len() < limit {
            break;
        }
        after = page.last().cloned();
    }

    let mut cursor: Option<(String, String)> = None;
    while !truncated {
        let limit = STOP_EFFECT_PAGE.min(MAX_STOP_EFFECTS - facts.len() + 1);
        let page = g.runtime_db.unresolved_effects_page(
            thread_id,
            cursor
                .as_ref()
                .map(|(subsystem, record)| (subsystem.as_str(), record.as_str())),
            limit,
        )?;
        for record in &page {
            if facts.len() == MAX_STOP_EFFECTS {
                truncated = true;
                break;
            }
            facts.push(unresolved_effect(
                &record.subsystem,
                &record.record_id,
                &record.kind,
            ));
            last_kept = format!("{}:{}", record.subsystem, record.record_id);
        }
        if truncated || page.len() < limit {
            break;
        }
        cursor = page
            .last()
            .map(|record| (record.subsystem.clone(), record.record_id.clone()));
    }

    if truncated {
        facts.push(unresolved_effect("stop_gather", &last_kept, "truncated"));
    }
    Ok(facts)
}

mod requests;
mod termination;
