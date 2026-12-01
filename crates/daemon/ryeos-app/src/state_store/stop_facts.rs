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
    /// The node itself: an operator action it carries out, a recovery path or
    /// a request whose owner went away.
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

impl StateStore {
    /// Atomically tombstone a stop against process attachment, record it, and
    /// return the identity (if any) that won the attach race before the stop.
    ///
    /// The record is one `thread_stop_requested` per call; the first stop of
    /// the thread also records `thread_stop_fenced`, the time from which the
    /// thread admits no new work. A terminal thread gets no facts: its run is
    /// already over. The first writer's origin is kept in `thread_runtime`; see
    /// [`runtime_db::StopOrigin`]. Authorization is the caller's: this records
    /// and stops whatever it is asked to.
    pub fn request_thread_stop(
        &self,
        thread_id: &str,
        request: &StopRequest,
    ) -> Result<RuntimeInfo> {
        self.request_thread_stop_recorded(thread_id, request)
            .map(|(runtime, _)| runtime)
    }

    /// [`Self::request_thread_stop`], also returning the facts it wrote so the
    /// caller can publish them.
    pub fn request_thread_stop_recorded(
        &self,
        thread_id: &str,
        request: &StopRequest,
    ) -> Result<(RuntimeInfo, Vec<PersistedEventRecord>)> {
        request.validate()?;
        let permit = self.acquire_write_permit()?;
        let active = self
            .active_in_process_handlers
            .lock()
            .map_err(|_| anyhow!("active in-process-handler registry poisoned"))?;
        let g = self.lock()?;
        let runtime = g
            .runtime_db
            .get_runtime_info(thread_id)?
            .ok_or_else(|| anyhow!("runtime row missing before stop request: {thread_id}"))?;
        if let Some(refusal) = in_process_stop_refusal_locked(&active, &runtime, thread_id) {
            bail!("{}", refusal.message(thread_id));
        }
        let stopped =
            g.runtime_db
                .request_thread_stop(thread_id, request.intent, request.origin.stored())?;
        let facts = self
            .record_stop_request_locked(
                &g,
                permit.cas_guard(),
                thread_id,
                request,
                stopped.stop_requested_at_ms,
            )
            .with_context(|| {
                format!("the stop of {thread_id} is durable, but its request was not recorded")
            })?;
        Ok((stopped, facts))
    }

    /// Record a stop that a runtime-level write just merged into the thread's
    /// row under this same lock (a child born under a stopped parent, a
    /// shutdown tombstone, a recovery fence): its request fact and, when the
    /// thread has none, its fence fact. The stop itself is already durable, so
    /// a missing write permit or a failed append is logged, never raised.
    pub(super) fn record_merged_stop_locked(
        &self,
        g: &Inner,
        permit: Option<&StateMutationPermit>,
        thread_id: &str,
        request: &StopRequest,
    ) -> Vec<PersistedEventRecord> {
        let result = (|| -> Result<Vec<PersistedEventRecord>> {
            request.validate()?;
            let permit =
                permit.ok_or_else(|| anyhow!("no write permit to record the merged stop"))?;
            let fenced_at = g
                .runtime_db
                .get_runtime_info(thread_id)?
                .and_then(|runtime| runtime.stop_requested_at_ms);
            self.record_stop_request_locked(g, permit.cas_guard(), thread_id, request, fenced_at)
        })();
        result.unwrap_or_else(|error| {
            tracing::warn!(
                thread_id,
                error = %format!("{error:#}"),
                "a stop is durable, but its request could not be recorded"
            );
            Vec::new()
        })
    }

    /// Whether the thread is running, its stop is requested, admission is
    /// open and its stop window (fence recorded, no termination) is open: the
    /// only state in which a stopped runtime's bounded records may reach the
    /// event store.
    pub fn stop_window_is_open(&self, thread_id: &str) -> Result<bool> {
        if !self
            .process_attachment_admission_open
            .load(Ordering::Acquire)
        {
            return Ok(false);
        }
        let g = self.lock()?;
        let Some(thread) = g.state_db.get_thread(thread_id)? else {
            return Ok(false);
        };
        if thread.status != ThreadStatus::Running.as_str() {
            return Ok(false);
        }
        let stopped = g
            .runtime_db
            .get_runtime_info(thread_id)?
            .is_some_and(|runtime| runtime.stop_intent.is_some());
        Ok(stopped && inside_stop_window(&g, thread_id)?)
    }

    /// Append the request fact, and the fence fact when the thread has none
    /// yet, for a thread whose stop columns were just merged under this same
    /// lock. The fence time is the merged stop's first request time.
    pub(super) fn record_stop_request_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        thread_id: &str,
        request: &StopRequest,
        fenced_at_ms: Option<i64>,
    ) -> Result<Vec<PersistedEventRecord>> {
        let Some(thread) = g.state_db.get_thread(thread_id)? else {
            return Ok(Vec::new());
        };
        if is_terminal_status(&thread.status) {
            return Ok(Vec::new());
        }
        let mut facts = vec![fact(
            ryeos_state::event_types::THREAD_STOP_REQUESTED,
            request.payload(),
        )];
        if !has_stop_fact(g, thread_id, ryeos_state::event_types::THREAD_STOP_FENCED)? {
            let fenced_at = fenced_at_ms
                .ok_or_else(|| anyhow!("stop of {thread_id} merged without a request time"))?;
            facts.push(fact(
                ryeos_state::event_types::THREAD_STOP_FENCED,
                json!({ "fenced_at": fenced_at }),
            ));
        }
        append_events_locked(g, Some(cas_guard), &thread.chain_root_id, thread_id, &facts)
    }

    /// Record that the stopped thread showed it saw its stop, once per source,
    /// inside its stop window. Returns the written fact, or nothing when the
    /// thread has no fence, is already terminated, or this source already
    /// acknowledged.
    pub fn acknowledge_thread_stop(
        &self,
        thread_id: &str,
        source: StopAckSource,
    ) -> Result<Vec<PersistedEventRecord>> {
        let permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        let Some(thread) = g.state_db.get_thread(thread_id)? else {
            return Ok(Vec::new());
        };
        self.acknowledge_thread_stop_locked(
            &g,
            permit.cas_guard(),
            &thread.chain_root_id,
            thread_id,
            source,
        )
    }

    pub(super) fn acknowledge_thread_stop_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        chain_root_id: &str,
        thread_id: &str,
        source: StopAckSource,
    ) -> Result<Vec<PersistedEventRecord>> {
        if !inside_stop_window(g, thread_id)? {
            return Ok(Vec::new());
        }
        let already = stop_fact_rows(
            g,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::THREAD_STOP_ACKNOWLEDGED,
        )?
        .iter()
        .any(|record| {
            record.payload.get("source").and_then(Value::as_str) == Some(source.as_str())
        });
        if already {
            return Ok(Vec::new());
        }
        append_events_locked(
            g,
            Some(cas_guard),
            chain_root_id,
            thread_id,
            &[fact(
                ryeos_state::event_types::THREAD_STOP_ACKNOWLEDGED,
                json!({
                    "source": source.as_str(),
                    "at": lillux::time::timestamp_millis(),
                }),
            )],
        )
    }

    /// Note that this daemon is about to kill a stopped thread's process, so a
    /// finalization racing the kill leaves the termination fact to the kill.
    pub fn mark_stop_kill_in_flight(&self, thread_id: &str) -> Result<()> {
        self.stop_kill_methods
            .lock()
            .map_err(|_| anyhow!("stop kill registry poisoned"))?
            .insert(thread_id.to_owned(), StopKillState::InFlight);
        Ok(())
    }

    /// Record how this daemon's kill of a stopped thread's process went. When
    /// the thread already reached its terminal (its runtime or launcher
    /// finalized it while the kill ran), the termination fact is written now;
    /// otherwise the method waits for the finalization. A delivered SIGKILL
    /// whose group was not yet observed empty waits in every case: its
    /// termination is written only when the thread is finalized after the
    /// group settles.
    pub fn record_stop_kill_method(
        &self,
        thread_id: &str,
        method: &str,
    ) -> Result<Vec<PersistedEventRecord>> {
        let permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        let mut kills = self
            .stop_kill_methods
            .lock()
            .map_err(|_| anyhow!("stop kill registry poisoned"))?;
        let thread = g.state_db.get_thread(thread_id)?;
        let settled_terminal = thread
            .as_ref()
            .is_some_and(|thread| is_terminal_status(&thread.status))
            && method != crate::process::SIGKILL_DELIVERED_UNSETTLED;
        if !settled_terminal {
            kills.insert(
                thread_id.to_owned(),
                StopKillState::Method(method.to_owned()),
            );
            return Ok(Vec::new());
        }
        kills.remove(thread_id);
        drop(kills);
        let thread = thread.expect("terminal thread row was read above");
        self.write_stop_termination_locked(
            &g,
            permit.cas_guard(),
            &thread.chain_root_id,
            thread_id,
            &thread.status,
            method,
        )
    }

    /// At a stopped thread's finalization, under the finalization's lock: the
    /// termination and unresolved-effect facts to commit just before its
    /// terminal event, or none while a kill of its process is still under way
    /// (that kill writes them once it returns).
    pub(super) fn stop_termination_for_finalize_locked(
        &self,
        g: &Inner,
        thread_id: &str,
        status: &str,
    ) -> Result<Vec<NewEventRecord>> {
        let method = {
            let mut kills = self
                .stop_kill_methods
                .lock()
                .map_err(|_| anyhow!("stop kill registry poisoned"))?;
            match kills.get(thread_id) {
                Some(StopKillState::InFlight) => return Ok(Vec::new()),
                Some(StopKillState::Method(method)) => {
                    let method = method.clone();
                    kills.remove(thread_id);
                    method
                }
                None => STOP_KILL_UNOBSERVED.to_owned(),
            }
        };
        self.stop_termination_facts_locked(g, thread_id, status, &method)
    }

    /// Write the termination facts of a thread that already reached its
    /// terminal, after this daemon's kill of its process returned.
    fn write_stop_termination_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        chain_root_id: &str,
        thread_id: &str,
        status: &str,
        kill_method: &str,
    ) -> Result<Vec<PersistedEventRecord>> {
        let facts = self.stop_termination_facts_locked(g, thread_id, status, kill_method)?;
        if facts.is_empty() {
            return Ok(Vec::new());
        }
        append_events_locked(g, Some(cas_guard), chain_root_id, thread_id, &facts)
    }

    /// `thread_stop_terminated` and then one `thread_effect_unresolved` per
    /// effect left unknown, once per thread and only for a thread whose stop
    /// was recorded (it holds a fence fact and no termination yet).
    fn stop_termination_facts_locked(
        &self,
        g: &Inner,
        thread_id: &str,
        status: &str,
        kill_method: &str,
    ) -> Result<Vec<NewEventRecord>> {
        if !inside_stop_window(g, thread_id)? {
            return Ok(Vec::new());
        }
        let mut terminated = json!({ "status": status, "kill_method": kill_method });
        if let Some(settlement) = g.runtime_db.latest_thread_process_settlement(thread_id)? {
            terminated["settlement_ref"] = Value::String(settlement.digest()?);
        }
        let mut facts = vec![fact(
            ryeos_state::event_types::THREAD_STOP_TERMINATED,
            terminated,
        )];
        facts.extend(gather_unresolved_effects(g, thread_id)?);
        Ok(facts)
    }

    /// Record that a record named by one of the thread's unresolved effects
    /// settled: one `thread_effect_resolved`, only when an unresolved fact for
    /// that record exists and no resolved one does.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_effect_resolved_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        chain_root_id: &str,
        thread_id: &str,
        subsystem: &str,
        record_id: &str,
        outcome: &str,
    ) -> Result<Vec<PersistedEventRecord>> {
        if !has_stop_fact(
            g,
            thread_id,
            ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
        )? {
            return Ok(Vec::new());
        }
        let names = |record: &PersistedEventRecord| {
            record.payload.get("subsystem").and_then(Value::as_str) == Some(subsystem)
                && record.payload.get("record_id").and_then(Value::as_str) == Some(record_id)
        };
        let unresolved = stop_fact_rows(
            g,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
        )?
        .iter()
        .any(|record| names(record));
        if !unresolved {
            return Ok(Vec::new());
        }
        let resolved = stop_fact_rows(
            g,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::THREAD_EFFECT_RESOLVED,
        )?
        .iter()
        .any(|record| names(record));
        if resolved {
            return Ok(Vec::new());
        }
        append_events_locked(
            g,
            Some(cas_guard),
            chain_root_id,
            thread_id,
            &[fact(
                ryeos_state::event_types::THREAD_EFFECT_RESOLVED,
                json!({ "subsystem": subsystem, "record_id": record_id, "outcome": outcome }),
            )],
        )
    }

    /// After a subsystem settled records of `thread_id`, record each of the
    /// thread's unresolved effects whose record now holds a settled state as
    /// resolved, with that state as its outcome. Tool calls resolve through
    /// their late results, not here. The settlement is already committed: a
    /// missing write permit or a failed append is logged and never undoes it.
    pub(super) fn resolve_settled_effects_locked(
        &self,
        g: &Inner,
        cas_guard: Option<&ryeos_state::CasMutationGuard>,
        thread_id: &str,
    ) -> Vec<PersistedEventRecord> {
        let result = (|| -> Result<Vec<PersistedEventRecord>> {
            if !has_stop_fact(
                g,
                thread_id,
                ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
            )? {
                return Ok(Vec::new());
            }
            let cas_guard =
                cas_guard.ok_or_else(|| anyhow!("no write permit to record a settled effect"))?;
            let Some(thread) = g.state_db.get_thread(thread_id)? else {
                return Ok(Vec::new());
            };
            let unresolved = stop_fact_rows(
                g,
                &thread.chain_root_id,
                thread_id,
                ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
            )?;
            let mut persisted = Vec::new();
            for fact in unresolved {
                let (Some(subsystem), Some(record_id)) = (
                    fact.payload.get("subsystem").and_then(Value::as_str),
                    fact.payload.get("record_id").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let Some(state) = g
                    .runtime_db
                    .unresolved_effect_record_state(thread_id, subsystem, record_id)?
                else {
                    continue;
                };
                if runtime_db::UNRESOLVED_EFFECT_STATES.contains(&state.as_str()) {
                    continue;
                }
                persisted.extend(self.record_effect_resolved_locked(
                    g,
                    cas_guard,
                    &thread.chain_root_id,
                    thread_id,
                    subsystem,
                    record_id,
                    &state,
                )?);
            }
            Ok(persisted)
        })();
        result.unwrap_or_else(|error| {
            tracing::warn!(
                thread_id,
                error = %format!("{error:#}"),
                "failed to record a settled effect of a stopped thread"
            );
            Vec::new()
        })
    }

    /// [`Self::resolve_settled_effects_locked`] under its own write permit and
    /// lock, for a settlement that committed through another lock scope.
    pub fn resolve_settled_effects(&self, thread_id: &str) -> Vec<PersistedEventRecord> {
        let permit = self.acquire_write_permit().ok();
        let Ok(g) = self.lock() else {
            return Vec::new();
        };
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            thread_id,
        )
    }

    /// [`Self::resolve_settled_effects`] for the parent of a child whose link
    /// just settled: the child launch was the parent's effect.
    pub(super) fn resolve_settled_child_launch_locked(
        &self,
        g: &Inner,
        cas_guard: Option<&ryeos_state::CasMutationGuard>,
        child_thread_id: &str,
    ) -> Vec<PersistedEventRecord> {
        match g.runtime_db.child_link_parent_and_relation(child_thread_id) {
            Ok(Some((parent, _))) => self.resolve_settled_effects_locked(g, cas_guard, &parent),
            Ok(None) => Vec::new(),
            Err(error) => {
                tracing::warn!(
                    child_thread_id,
                    error = %format!("{error:#}"),
                    "failed to find the parent of a settled child launch"
                );
                Vec::new()
            }
        }
    }

    /// A runtime sent tool results for a thread that already reached its
    /// terminal. The results stay refused; each one that closes a tool call
    /// left open at the thread's stop records that call as resolved.
    pub fn record_late_tool_results(
        &self,
        chain_root_id: &str,
        thread_id: &str,
        events: &[(String, Value)],
    ) -> Result<Vec<PersistedEventRecord>> {
        let operations: BTreeSet<&str> = events
            .iter()
            .filter(|(event_type, _)| event_type == ryeos_state::event_types::TOOL_CALL_RESULT)
            .filter_map(|(_, payload)| tool_call_operation_id(payload))
            .collect();
        if operations.is_empty() {
            return Ok(Vec::new());
        }
        let permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        let mut persisted = Vec::new();
        for operation_id in operations {
            persisted.extend(self.record_effect_resolved_locked(
                &g,
                permit.cas_guard(),
                chain_root_id,
                thread_id,
                STOP_EFFECT_TOOL_CALL,
                operation_id,
                "result_after_termination",
            )?);
        }
        Ok(persisted)
    }
}
