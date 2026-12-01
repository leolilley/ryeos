//! The relay between the bridge and the tool.
//!
//! Upward, every message the tool sends is passed to the bridge with
//! `testimony: {kind: worker_asserted, adapter_digest}`. Every message the
//! adapter makes itself carries `kind: adapter_generated`: the `cancelled`
//! answer to a permission still pending when its turn is cancelled, a turn
//! end the adapter emits at cancel, a refusal of a tool message it cannot
//! map, the answer to a resume the adapter declares loaded, the immediate
//! acknowledgement of a first-generation prompt, and a turn end it emits
//! when the tool exits or its output breaks mid-turn. The digest is
//! always the capture digest the launch handed down.
//!
//! Downward, the bridge's requests reach the tool with the adapter's own
//! ids; a reply to a tool request keeps the tool's id. One state machine on
//! one thread owns both writers, so ordering is exactly the order in which
//! the two inputs were read.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use crate::acp::{
    Generation, Testimony, UNKNOWN_UPDATE_METHOD, cancelled_outcome, fill_tool_call_kind,
    filter_options, infer_generation, is_known_update_kind, unknown_update_params,
};
use crate::config::{CancelBehaviour, ReplayReadiness, ToolData};

/// The longest line read from either side.
pub const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
/// The most tool-call kinds remembered for the fix-up rule.
const MAX_REMEMBERED_TOOL_CALLS: usize = 4096;

/// Method of the record the adapter sends up when it answers a pending
/// permission itself.
pub const ADAPTER_ANSWERED_METHOD: &str = "acp.adapter_answered";
/// Method of the record the adapter sends up when it refuses a tool message
/// it cannot map.
pub const ADAPTER_REFUSED_METHOD: &str = "acp.adapter_refused";
/// The code on a turn end the adapter emits after the cancel timeout.
pub const CANCEL_TIMEOUT_CODE: &str = "cancel_timeout";
/// The code on a turn end the adapter emits at once under `interrupt`.
pub const CANCEL_INTERRUPT_CODE: &str = "cancel_interrupt";
/// The code on a turn end the adapter emits when the tool exits mid-turn.
pub const TOOL_EXITED_CODE: &str = "tool_exited_mid_turn";
/// The code on a turn end the adapter emits when the tool's output breaks
/// mid-turn (an unreadable or malformed line).
pub const TOOL_STREAM_BROKEN_CODE: &str = "tool_stream_broken";
/// Method under which the first generation's real prompt response passes up.
/// The bridge's prompt request is answered at once with an acknowledgement,
/// so a turn never holds the bridge's route call open; the turn ends on this
/// notification instead.
pub const PROMPT_RESPONSE_METHOD: &str = "acp.prompt_response";

/// One input to the state machine.
pub enum Input {
    Bridge(Value),
    BridgeClosed,
    Tool(Value),
    ToolClosed,
    Fault(Side, String),
}

#[derive(Clone, Copy)]
pub enum Side {
    Bridge,
    Tool,
}

/// Read newline-delimited JSON from `source` and send each message, then
/// the side's close, on `inputs`.
pub fn spawn_reader(
    source: impl Read + Send + 'static,
    side: Side,
    inputs: Sender<Input>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(source);
        loop {
            let mut line = Vec::new();
            let read = match (&mut reader)
                .take((MAX_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line)
            {
                Ok(read) => read,
                Err(error) => {
                    let _ = inputs.send(Input::Fault(side, format!("read input: {error}")));
                    return;
                }
            };
            if read == 0 {
                let _ = inputs.send(match side {
                    Side::Bridge => Input::BridgeClosed,
                    Side::Tool => Input::ToolClosed,
                });
                return;
            }
            if line.len() > MAX_LINE_BYTES {
                let _ = inputs.send(Input::Fault(
                    side,
                    "an input line exceeds its bound".to_owned(),
                ));
                return;
            }
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            if line.is_empty() {
                continue;
            }
            // Never echo the line: it can carry task data.
            let message = match serde_json::from_slice::<Value>(&line) {
                Ok(message) if message.is_object() => message,
                _ => {
                    let _ = inputs.send(Input::Fault(
                        side,
                        match side {
                            Side::Bridge => "the bridge sent a line that is not a JSON object",
                            Side::Tool => "the tool sent a line that is not a JSON object",
                        }
                        .to_owned(),
                    ));
                    return;
                }
            };
            let sent = inputs.send(match side {
                Side::Bridge => Input::Bridge(message),
                Side::Tool => Input::Tool(message),
            });
            if sent.is_err() {
                return;
            }
        }
    })
}

/// A bridge request forwarded to the tool, by the adapter's id for it.
struct Down {
    bridge_id: Value,
    method: String,
    /// The adapter already answered the bridge; the tool's own answer is
    /// dropped when it comes.
    answered: bool,
}

/// The one turn in flight.
struct Turn {
    session_id: Value,
    bridge_id: Value,
    tool_id: u64,
    /// The prompt request has not been answered yet.
    response_pending: bool,
    /// The tool has shown the prompt is queued: an update of the turn or the
    /// prompt response.
    queued: bool,
    cancel: Option<CancelInProgress>,
}

struct CancelInProgress {
    deadline: Instant,
    /// The cancel has been written to the tool.
    sent: bool,
}

struct PendingPermission {
    id: Value,
    session_id: Value,
}

struct Replay {
    tool_id: u64,
    last_update: Instant,
}

/// Whether the loop continues.
#[derive(Debug, PartialEq, Eq)]
pub enum Flow {
    Continue,
    /// The bridge closed its input: wind down.
    Finished,
    /// The tool's group was stopped after a cancel timeout; the turn end was
    /// sent and nothing more can be relayed.
    ToolStopped,
}

pub struct Relay {
    digest: String,
    data: ToolData,
    upward: Box<dyn Write + Send>,
    tool_in: Box<dyn Write + Send>,
    tool_group: u32,
    generation: Option<Generation>,
    next_tool_id: u64,
    down: HashMap<u64, Down>,
    turn: Option<Turn>,
    permissions: HashMap<String, PendingPermission>,
    answered_by_adapter: HashSet<String>,
    tool_call_kinds: Map<String, Value>,
    replay: Option<Replay>,
    /// The tool's own end of a turn the adapter already ended is dropped.
    drop_response: HashSet<u64>,
    drop_next_idle: bool,
}

fn key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

impl Relay {
    pub fn new(
        digest: String,
        data: ToolData,
        upward: Box<dyn Write + Send>,
        tool_in: Box<dyn Write + Send>,
        tool_group: u32,
    ) -> Self {
        Self {
            digest,
            data,
            upward,
            tool_in,
            tool_group,
            generation: None,
            next_tool_id: 1,
            down: HashMap::new(),
            turn: None,
            permissions: HashMap::new(),
            answered_by_adapter: HashSet::new(),
            tool_call_kinds: Map::new(),
            replay: None,
            drop_response: HashSet::new(),
            drop_next_idle: false,
        }
    }

    /// Serve until the bridge closes, the tool dies, or a cancel timeout
    /// stops the tool.
    pub fn run(&mut self, inputs: &Receiver<Input>) -> Result<Flow, String> {
        loop {
            let wait = self
                .next_deadline()
                .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(3600));
            let flow = match inputs.recv_timeout(wait) {
                Ok(Input::Bridge(message)) => self.from_bridge(message)?,
                Ok(Input::Tool(message)) => self.from_tool(message)?,
                Ok(Input::BridgeClosed) => Flow::Finished,
                Ok(Input::ToolClosed) => {
                    // The turn still ends under the bridge's id, in the
                    // adapter's word, before the adapter stops.
                    self.end_turn_by_adapter(TOOL_EXITED_CODE)?;
                    return Err("the tool closed its output".to_owned());
                }
                Ok(Input::Fault(Side::Tool, error)) => {
                    self.end_turn_by_adapter(TOOL_STREAM_BROKEN_CODE)?;
                    return Err(error);
                }
                Ok(Input::Fault(Side::Bridge, error)) => return Err(error),
                Err(RecvTimeoutError::Timeout) => Flow::Continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("both inputs closed without a close".to_owned());
                }
            };
            if flow != Flow::Continue {
                return Ok(flow);
            }
            let flow = self.on_time()?;
            if flow != Flow::Continue {
                return Ok(flow);
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let cancel = self
            .turn
            .as_ref()
            .and_then(|turn| turn.cancel.as_ref())
            .map(|cancel| cancel.deadline);
        let quiet = match (&self.replay, self.data.replay) {
            (Some(replay), ReplayReadiness::QuietIsLoaded { window }) => {
                Some(replay.last_update + window)
            }
            _ => None,
        };
        match (cancel, quiet) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn on_time(&mut self) -> Result<Flow, String> {
        let now = Instant::now();
        if let (Some(replay), ReplayReadiness::QuietIsLoaded { window }) =
            (&self.replay, self.data.replay)
            && now >= replay.last_update + window
        {
            let tool_id = replay.tool_id;
            self.replay = None;
            if let Some(down) = self.down.get_mut(&tool_id)
                && !down.answered
            {
                down.answered = true;
                let bridge_id = down.bridge_id.clone();
                self.up(
                    json!({"id": bridge_id, "result": {}}),
                    Testimony::AdapterGenerated,
                )?;
            }
        }
        let timed_out = self
            .turn
            .as_ref()
            .and_then(|turn| turn.cancel.as_ref())
            .is_some_and(|cancel| now >= cancel.deadline);
        if timed_out {
            lillux::child_group::signal_group(
                self.tool_group,
                lillux::child_group::GroupSignal::Kill,
            );
            self.end_turn_by_adapter(CANCEL_TIMEOUT_CODE)?;
            return Ok(Flow::ToolStopped);
        }
        Ok(Flow::Continue)
    }

    // ---- upward and downward writes ----

    fn up(&mut self, mut message: Value, testimony: Testimony) -> Result<(), String> {
        message["testimony"] = testimony.value(&self.digest);
        write_line(&mut self.upward, &message)
            .map_err(|error| format!("write to the bridge: {error}"))
    }

    fn down_write(&mut self, mut message: Value) -> Result<(), String> {
        message["jsonrpc"] = json!("2.0");
        write_line(&mut self.tool_in, &message)
            .map_err(|error| format!("write to the tool: {error}"))
    }

    fn forward_request(
        &mut self,
        bridge_id: Value,
        method: &str,
        params: Value,
    ) -> Result<u64, String> {
        let tool_id = self.next_tool_id;
        self.next_tool_id += 1;
        self.down.insert(
            tool_id,
            Down {
                bridge_id,
                method: method.to_owned(),
                answered: false,
            },
        );
        self.down_write(json!({"id": tool_id, "method": method, "params": params}))?;
        Ok(tool_id)
    }

    fn refuse_up(&mut self, bridge_id: &Value, message: &str) -> Result<(), String> {
        self.up(
            json!({"id": bridge_id, "error": {"code": -32000, "message": message}}),
            Testimony::AdapterGenerated,
        )
    }

    // ---- from the bridge ----

    fn from_bridge(&mut self, message: Value) -> Result<Flow, String> {
        let id = message.get("id").filter(|id| !id.is_null()).cloned();
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
        match (id, method) {
            (Some(id), Some(method)) => self.bridge_request(id, &method, params)?,
            (None, Some(method)) => {
                if method == "session/cancel" {
                    self.cancel(params)?;
                }
                // Any other notification (the bridge's `initialized`, for
                // one) has no counterpart in the tool's protocol.
            }
            (Some(id), None) => self.bridge_reply(&id, message)?,
            (None, None) => {
                return Err("the bridge sent a message with neither id nor method".to_owned());
            }
        }
        Ok(Flow::Continue)
    }

    fn bridge_request(&mut self, id: Value, method: &str, params: Value) -> Result<(), String> {
        match method {
            "session/cancel" => {
                self.cancel(params)?;
                self.up(json!({"id": id, "result": {}}), Testimony::AdapterGenerated)
            }
            "session/load" | "session/resume" => {
                let Some(generation) = self.generation else {
                    return self.refuse_up(&id, "a session is resumed only after initialize");
                };
                let tool_id = self.forward_request(id, generation.resume_method(), params)?;
                self.replay = Some(Replay {
                    tool_id,
                    last_update: Instant::now(),
                });
                Ok(())
            }
            "session/prompt" => {
                if self.turn.is_some() {
                    return self.refuse_up(&id, "a prompt is already running in this session");
                }
                let session_id = params.get("sessionId").cloned().unwrap_or(Value::Null);
                // A late end of a turn the adapter ended belongs to no new
                // turn.
                self.drop_next_idle = false;
                let tool_id = self.forward_request(id.clone(), method, params)?;
                if self.generation == Some(Generation::V1) {
                    // The first generation answers the prompt only at the
                    // turn's end. The bridge's request is acknowledged now,
                    // with nothing a turn-end rule can read, so the bridge
                    // can dispatch a cancel while the turn runs; the tool's
                    // own answer passes up later as a notification.
                    if let Some(down) = self.down.get_mut(&tool_id) {
                        down.answered = true;
                    }
                    self.up(json!({"id": id, "result": {}}), Testimony::AdapterGenerated)?;
                }
                self.turn = Some(Turn {
                    session_id,
                    bridge_id: id,
                    tool_id,
                    response_pending: true,
                    queued: false,
                    cancel: None,
                });
                Ok(())
            }
            _ => self.forward_request(id, method, params).map(drop),
        }
    }

    fn bridge_reply(&mut self, id: &Value, message: Value) -> Result<(), String> {
        let key = key(id);
        if self.answered_by_adapter.remove(&key) {
            // The adapter already answered this request at cancel.
            return Ok(());
        }
        if self.permissions.remove(&key).is_none() {
            return Err("the bridge answered a request the tool did not make".to_owned());
        }
        let mut reply = json!({"id": id});
        if let Some(result) = message.get("result") {
            reply["result"] = result.clone();
        } else if let Some(error) = message.get("error") {
            reply["error"] = error.clone();
        } else {
            return Err("the bridge's reply has neither a result nor an error".to_owned());
        }
        self.down_write(reply)
    }

    fn cancel(&mut self, params: Value) -> Result<(), String> {
        let Some(turn) = self.turn.as_ref() else {
            // No turn: the cancel still reaches the tool, which drops it.
            return self.down_write(json!({"method": "session/cancel", "params": params}));
        };
        if turn.cancel.is_some() {
            return Ok(());
        }
        let session_id = turn.session_id.clone();
        let queued = turn.queued;
        self.answer_pending_permissions()?;
        let deadline = Instant::now() + self.data.cancel_timeout;
        let send_now = match self.data.cancel {
            CancelBehaviour::Interrupt => {
                self.send_cancel(&session_id)?;
                return self.end_turn_by_adapter(CANCEL_INTERRUPT_CODE);
            }
            CancelBehaviour::WaitForPrompt => true,
            CancelBehaviour::QueueThenCancel => queued,
        };
        if send_now {
            self.send_cancel(&session_id)?;
        }
        if let Some(turn) = self.turn.as_mut() {
            turn.cancel = Some(CancelInProgress {
                deadline,
                sent: send_now,
            });
        }
        Ok(())
    }

    fn send_cancel(&mut self, session_id: &Value) -> Result<(), String> {
        self.down_write(json!({"method": "session/cancel", "params": {"sessionId": session_id}}))
    }

    /// Answer every pending permission `cancelled` and record each answer
    /// upward as the adapter's own.
    fn answer_pending_permissions(&mut self) -> Result<(), String> {
        let pending: Vec<(String, PendingPermission)> = self.permissions.drain().collect();
        for (key, permission) in pending {
            self.answer_permission_cancelled(key, permission)?;
        }
        Ok(())
    }

    fn answer_permission_cancelled(
        &mut self,
        key: String,
        permission: PendingPermission,
    ) -> Result<(), String> {
        self.down_write(json!({"id": permission.id, "result": cancelled_outcome()}))?;
        self.answered_by_adapter.insert(key);
        self.up(
            json!({
                "method": ADAPTER_ANSWERED_METHOD,
                "params": {
                    "requestId": permission.id,
                    "sessionId": permission.session_id,
                    "outcome": "cancelled",
                    "reason": "turn_cancelled",
                }
            }),
            Testimony::AdapterGenerated,
        )
    }

    /// End the turn under the bridge's id without the tool: the prompt's
    /// answer if it is still pending, and in the second generation the idle
    /// state the bridge's turn rule ends on. The tool's own later end is
    /// dropped.
    fn end_turn_by_adapter(&mut self, code: &str) -> Result<(), String> {
        let Some(turn) = self.turn.take() else {
            return Ok(());
        };
        let end = json!({"stopReason": "cancelled", "adapterCode": code});
        let v2 = self.generation == Some(Generation::V2);
        if self.generation == Some(Generation::V1) {
            // The bridge's prompt was acknowledged at once; the end passes up
            // where the tool's own end would have, in the adapter's word.
            if turn.response_pending {
                self.drop_response.insert(turn.tool_id);
            }
            return self.up(
                json!({
                    "method": PROMPT_RESPONSE_METHOD,
                    "params": {"sessionId": turn.session_id, "outcome": "result", "result": end},
                }),
                Testimony::AdapterGenerated,
            );
        }
        if turn.response_pending {
            if let Some(down) = self.down.get_mut(&turn.tool_id) {
                down.answered = true;
            }
            self.drop_response.insert(turn.tool_id);
            // In the second generation the prompt answer is never the turn's
            // end, so it carries no stop reason: the idle state below is.
            let answer = if v2 {
                json!({"adapterCode": code})
            } else {
                end.clone()
            };
            self.up(
                json!({"id": turn.bridge_id, "result": answer}),
                Testimony::AdapterGenerated,
            )?;
        }
        if v2 {
            self.drop_next_idle = true;
            let mut update = end;
            update["sessionUpdate"] = json!("state_update");
            update["state"] = json!("idle");
            self.up(
                json!({
                    "method": "session/update",
                    "params": {"sessionId": turn.session_id, "update": update},
                    "replay": false,
                }),
                Testimony::AdapterGenerated,
            )?;
        }
        Ok(())
    }

    // ---- from the tool ----

    fn from_tool(&mut self, message: Value) -> Result<Flow, String> {
        let id = message.get("id").filter(|id| !id.is_null()).cloned();
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned);
        match (id, method) {
            (Some(id), None) => self.tool_response(&id, &message)?,
            (None, Some(method)) => {
                if method == "session/update" {
                    let params = message.get("params").cloned().unwrap_or(Value::Null);
                    self.tool_update(params)?;
                } else {
                    self.refuse_tool_message(&method, "the notification has no mapping")?;
                }
            }
            (Some(id), Some(method)) => {
                let params = message.get("params").cloned().unwrap_or(Value::Null);
                self.tool_request(id, &method, params)?;
            }
            (None, None) => {
                self.refuse_tool_message("", "the message has neither id nor method")?;
            }
        }
        Ok(Flow::Continue)
    }

    fn refuse_tool_message(&mut self, method: &str, reason: &str) -> Result<(), String> {
        let (method, _) = bounded(method, 256);
        self.up(
            json!({"method": ADAPTER_REFUSED_METHOD, "params": {"method": method, "reason": reason}}),
            Testimony::AdapterGenerated,
        )
    }

    fn tool_response(&mut self, id: &Value, message: &Value) -> Result<(), String> {
        let Some(tool_id) = id.as_u64() else {
            return self.refuse_tool_message("", "the response names an id the adapter never sent");
        };
        let Some(down) = self.down.remove(&tool_id) else {
            return self.refuse_tool_message("", "the response names an id the adapter never sent");
        };
        if down.method == "session/prompt"
            && self.generation == Some(Generation::V1)
            && !self.drop_response.remove(&tool_id)
        {
            return self.relay_v1_prompt_response(tool_id, message);
        }
        if self.drop_response.remove(&tool_id) || down.answered {
            if self
                .replay
                .as_ref()
                .is_some_and(|replay| replay.tool_id == tool_id)
            {
                self.replay = None;
            }
            return Ok(());
        }
        let mut upward = json!({"id": down.bridge_id});
        if let Some(error) = message.get("error") {
            upward["error"] = error.clone();
        } else {
            let mut result = message.get("result").cloned().unwrap_or(Value::Null);
            if down.method == "initialize" {
                match self.initialized(&result) {
                    Ok(relay) => result["relay"] = relay,
                    Err(refusal) => {
                        self.refuse_up(&down.bridge_id, &refusal)?;
                        return Err(refusal);
                    }
                }
            }
            upward["result"] = result;
        }
        match down.method.as_str() {
            "session/prompt" => self.prompt_answered(tool_id)?,
            "session/load" | "session/resume" => {
                if self
                    .replay
                    .as_ref()
                    .is_some_and(|replay| replay.tool_id == tool_id)
                {
                    self.replay = None;
                }
            }
            _ => {}
        }
        self.up(upward, Testimony::WorkerAsserted)
    }

    /// The facts the adapter adds to the initialize result: the generation
    /// it inferred beside the number the tool advertised, the sha256 of the
    /// tool bytes it verified, and the sign-in method of the declared kind.
    fn initialized(&mut self, result: &Value) -> Result<Value, String> {
        let generation = infer_generation(result)?;
        self.generation = Some(generation);
        let auth_method = match self.data.auth_method_kind.wire_name() {
            None => Value::Null,
            Some(kind) => result
                .get("authMethods")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|method| {
                    method.get("type").and_then(Value::as_str) == Some(kind)
                        || method.get("kind").and_then(Value::as_str) == Some(kind)
                })
                .and_then(|method| method.get("id"))
                .cloned()
                .ok_or_else(|| {
                    format!("the tool advertises no sign-in method of the declared kind `{kind}`")
                })?,
        };
        Ok(json!({
            "generation": generation.as_str(),
            "advertisedProtocolVersion": result.get("protocolVersion").cloned().unwrap_or(Value::Null),
            "toolExecutableSha256": self.data.tool_sha256,
            "authMethod": auth_method,
        }))
    }

    /// Pass the first generation's prompt response up as the tool's own
    /// word: its result or error unchanged, under the turn's session.
    fn relay_v1_prompt_response(&mut self, tool_id: u64, message: &Value) -> Result<(), String> {
        let session_id = self
            .turn
            .as_ref()
            .filter(|turn| turn.tool_id == tool_id)
            .map(|turn| turn.session_id.clone());
        let Some(session_id) = session_id else {
            // The turn already ended in the adapter's word.
            return Ok(());
        };
        let params = match (message.get("result"), message.get("error")) {
            (_, Some(error)) => {
                json!({"sessionId": session_id, "outcome": "error", "error": error})
            }
            (result, None) => json!({
                "sessionId": session_id,
                "outcome": "result",
                "result": result.cloned().unwrap_or(Value::Null),
            }),
        };
        self.prompt_answered(tool_id)?;
        self.up(
            json!({"method": PROMPT_RESPONSE_METHOD, "params": params}),
            Testimony::WorkerAsserted,
        )
    }

    fn prompt_answered(&mut self, tool_id: u64) -> Result<(), String> {
        let Some(turn) = self.turn.as_mut().filter(|turn| turn.tool_id == tool_id) else {
            return Ok(());
        };
        turn.response_pending = false;
        turn.queued = true;
        if self.generation == Some(Generation::V1) {
            // The first generation's prompt response is the turn's end.
            self.turn = None;
            return Ok(());
        }
        self.send_held_cancel()
    }

    /// Under `queue_then_cancel`, send a held cancel once the prompt is
    /// queued.
    fn send_held_cancel(&mut self) -> Result<(), String> {
        let Some(turn) = self.turn.as_mut() else {
            return Ok(());
        };
        let Some(cancel) = turn.cancel.as_mut() else {
            return Ok(());
        };
        if cancel.sent {
            return Ok(());
        }
        cancel.sent = true;
        let session_id = turn.session_id.clone();
        self.send_cancel(&session_id)
    }

    fn tool_update(&mut self, params: Value) -> Result<(), String> {
        let session_id = params.get("sessionId").cloned().unwrap_or(Value::Null);
        let update = params.get("update").cloned().unwrap_or(Value::Null);
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let replay = match self.replay.as_mut() {
            Some(replay) => {
                replay.last_update = Instant::now();
                true
            }
            None => false,
        };
        if matches!(kind.as_str(), "tool_call" | "tool_call_update")
            && let (Some(id), Some(tool_kind)) = (
                update.get("toolCallId").and_then(Value::as_str),
                update.get("kind").filter(|kind| !kind.is_null()),
            )
            && (self.tool_call_kinds.len() < MAX_REMEMBERED_TOOL_CALLS
                || self.tool_call_kinds.contains_key(id))
        {
            self.tool_call_kinds
                .insert(id.to_owned(), tool_kind.clone());
        }
        // A replayed update belongs to a turn that already happened: it never
        // marks, ends or counts a turn.
        if !replay {
            if let Some(turn) = self.turn.as_mut() {
                turn.queued = true;
            }
            self.send_held_cancel()?;
            let idle = kind == "state_update"
                && update.get("state").and_then(Value::as_str) == Some("idle");
            if idle && self.generation == Some(Generation::V2) {
                if self.drop_next_idle {
                    self.drop_next_idle = false;
                    return Ok(());
                }
                self.turn = None;
            }
        }
        let message = if is_known_update_kind(&kind) {
            json!({"method": "session/update", "params": params, "replay": replay})
        } else {
            json!({
                "method": UNKNOWN_UPDATE_METHOD,
                "params": unknown_update_params(&session_id, &kind, &update),
                "replay": replay,
            })
        };
        self.up(message, Testimony::WorkerAsserted)
    }

    fn tool_request(&mut self, id: Value, method: &str, mut params: Value) -> Result<(), String> {
        if method != "session/request_permission" {
            self.down_write(json!({
                "id": id,
                "error": {"code": -32601, "message": "the client offers no such method"}
            }))?;
            return self.refuse_tool_message(method, "the request has no mapping");
        }
        let key = key(&id);
        if self.permissions.contains_key(&key) || self.answered_by_adapter.contains(&key) {
            self.down_write(json!({
                "id": id,
                "error": {"code": -32600, "message": "the request id is already pending"}
            }))?;
            return self.refuse_tool_message(method, "the request reused a pending id");
        }
        let session_id = params.get("sessionId").cloned().unwrap_or(Value::Null);
        let permission = PendingPermission {
            id: id.clone(),
            session_id,
        };
        if self.turn.as_ref().is_some_and(|turn| turn.cancel.is_some()) {
            // The turn is being cancelled: the request is answered at once.
            return self.answer_permission_cancelled(key, permission);
        }
        filter_options(&mut params, &self.data.never_offered);
        if self.data.fill_tool_call_kind {
            fill_tool_call_kind(&mut params, &self.tool_call_kinds);
        }
        self.permissions.insert(key, permission);
        self.up(
            json!({"id": id, "method": method, "params": params}),
            Testimony::WorkerAsserted,
        )
    }
}

fn bounded(text: &str, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text.to_owned(), false);
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

fn write_line(out: &mut dyn Write, message: &Value) -> std::io::Result<()> {
    let mut frame = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    frame.push(b'\n');
    out.write_all(&frame)?;
    out.flush()
}
