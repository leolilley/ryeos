//! What the adapter reads from the protocol itself: the generation a tool
//! speaks, the update kinds it knows, the bounded envelope for the ones it
//! does not, and the testimony every upward message carries.

use serde_json::{Map, Value, json};

/// The protocol generation, decided from the initialize response's shape.
/// The advertised `protocolVersion` number is recorded but never trusted:
/// some tools report a later number with the earlier shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    /// The prompt response carries the turn's `stopReason`.
    V1,
    /// The prompt returns early; the turn ends with a `state_update` whose
    /// `state` is `idle`.
    V2,
}

impl Generation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }

    /// The method a resumed session is loaded with in this generation.
    pub fn resume_method(self) -> &'static str {
        match self {
            Self::V1 => "session/load",
            Self::V2 => "session/resume",
        }
    }
}

/// Infer the generation from the initialize result. The first generation's
/// result carries an `agentCapabilities` object; the second's carries a
/// `capabilities` object and no `agentCapabilities`. Any other shape is
/// refused rather than guessed.
pub fn infer_generation(result: &Value) -> Result<Generation, String> {
    let object = result
        .as_object()
        .ok_or("the initialize result is not an object")?;
    let first = object
        .get("agentCapabilities")
        .is_some_and(Value::is_object);
    let second = object.get("capabilities").is_some_and(Value::is_object);
    match (first, second) {
        (true, _) => Ok(Generation::V1),
        (false, true) => Ok(Generation::V2),
        (false, false) => {
            Err("the initialize result has neither generation's capability shape".to_owned())
        }
    }
}

/// The `sessionUpdate` kinds relayed as they are. Anything else passes up in
/// the bounded unknown-update envelope.
const KNOWN_UPDATE_KINDS: [&str; 12] = [
    "agent_message_chunk",
    "agent_thought_chunk",
    "available_commands_update",
    "config_option_update",
    "current_mode_update",
    "plan",
    "session_info_update",
    "state_update",
    "tool_call",
    "tool_call_update",
    "usage_update",
    "user_message_chunk",
];

pub fn is_known_update_kind(kind: &str) -> bool {
    KNOWN_UPDATE_KINDS.contains(&kind)
}

/// The method an unknown update passes up under.
pub const UNKNOWN_UPDATE_METHOD: &str = "acp.update_unknown";
/// The most raw bytes of one unknown update carried upward.
pub const UNKNOWN_UPDATE_MAX_BYTES: usize = 64 * 1024;
const MAX_KIND_BYTES: usize = 256;

/// The envelope for an update kind the adapter does not know: the session,
/// the kind as the tool spelled it (bounded), and the raw update as JSON text
/// cut at the bound on a character boundary, with a marker saying whether it
/// was cut and how long it was.
pub fn unknown_update_params(session_id: &Value, kind: &str, update: &Value) -> Value {
    let raw = serde_json::to_string(update).unwrap_or_default();
    let original_bytes = raw.len();
    let (raw, truncated) = truncate_on_char_boundary(raw, UNKNOWN_UPDATE_MAX_BYTES);
    let (kind, _) = truncate_on_char_boundary(kind.to_owned(), MAX_KIND_BYTES);
    json!({
        "sessionId": session_id,
        "kind": kind,
        "raw": raw,
        "truncated": truncated,
        "originalBytes": original_bytes,
    })
}

fn truncate_on_char_boundary(mut text: String, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text, false);
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    (text, true)
}

/// Who made an upward message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Testimony {
    /// The worker said it; the adapter relayed it.
    WorkerAsserted,
    /// The adapter made it itself.
    AdapterGenerated,
}

impl Testimony {
    pub fn value(self, adapter_digest: &str) -> Value {
        let kind = match self {
            Self::WorkerAsserted => "worker_asserted",
            Self::AdapterGenerated => "adapter_generated",
        };
        json!({"kind": kind, "adapter_digest": adapter_digest})
    }
}

/// The permission outcome the adapter answers a pending request with when its
/// turn is cancelled.
pub fn cancelled_outcome() -> Value {
    json!({"outcome": {"outcome": "cancelled"}})
}

/// Remove the options whose `kind` is never offered upward.
pub fn filter_options(params: &mut Value, never_offered: &[String]) {
    if never_offered.is_empty() {
        return;
    }
    if let Some(options) = params.get_mut("options").and_then(Value::as_array_mut) {
        options.retain(|option| {
            option
                .get("kind")
                .and_then(Value::as_str)
                .is_none_or(|kind| !never_offered.iter().any(|never| never == kind))
        });
    }
}

/// Fill a permission request's missing `toolCall.kind` from the kinds the
/// earlier tool calls reported, by tool-call id.
pub fn fill_tool_call_kind(params: &mut Value, known: &Map<String, Value>) {
    let Some(tool_call) = params.get_mut("toolCall").and_then(Value::as_object_mut) else {
        return;
    };
    if tool_call.get("kind").is_some_and(|kind| !kind.is_null()) {
        return;
    }
    let Some(kind) = tool_call
        .get("toolCallId")
        .and_then(Value::as_str)
        .and_then(|id| known.get(id))
        .cloned()
    else {
        return;
    };
    tool_call.insert("kind".to_owned(), kind);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generation_is_inferred_from_the_initialize_shape() {
        // A second-generation number with the first generation's shape is the
        // first generation: the number is recorded, never trusted.
        let first = json!({"protocolVersion": 2, "agentCapabilities": {}, "agentInfo": {}});
        assert_eq!(infer_generation(&first).unwrap(), Generation::V1);
        let second = json!({"protocolVersion": 1, "capabilities": {}});
        assert_eq!(infer_generation(&second).unwrap(), Generation::V2);
        assert!(infer_generation(&json!({"protocolVersion": 1})).is_err());
        assert!(infer_generation(&json!([])).is_err());
        assert_eq!(Generation::V1.resume_method(), "session/load");
        assert_eq!(Generation::V2.resume_method(), "session/resume");
    }

    #[test]
    fn an_unknown_update_is_bounded_with_a_marker() {
        let small = unknown_update_params(&json!("s"), "vendor_x", &json!({"a": 1}));
        assert_eq!(small["truncated"], false);
        assert_eq!(small["raw"], "{\"a\":1}");
        let big = json!({"text": "é".repeat(UNKNOWN_UPDATE_MAX_BYTES)});
        let cut = unknown_update_params(&json!("s"), &"k".repeat(1000), &big);
        assert_eq!(cut["truncated"], true);
        assert!(cut["raw"].as_str().unwrap().len() <= UNKNOWN_UPDATE_MAX_BYTES);
        assert!(cut["originalBytes"].as_u64().unwrap() > UNKNOWN_UPDATE_MAX_BYTES as u64);
        assert_eq!(cut["kind"].as_str().unwrap().len(), MAX_KIND_BYTES);
    }

    #[test]
    fn options_are_filtered_and_a_missing_kind_is_filled_by_id() {
        let mut params = json!({
            "toolCall": {"toolCallId": "t1"},
            "options": [
                {"optionId": "a", "kind": "allow_once", "name": "Allow"},
                {"optionId": "b", "kind": "allow_always", "name": "Always"},
            ]
        });
        filter_options(&mut params, &["allow_always".to_owned()]);
        assert_eq!(params["options"].as_array().unwrap().len(), 1);
        let mut known = Map::new();
        known.insert("t1".to_owned(), json!("edit"));
        fill_tool_call_kind(&mut params, &known);
        assert_eq!(params["toolCall"]["kind"], "edit");
        // A kind the request already carries is never replaced.
        known.insert("t1".to_owned(), json!("execute"));
        fill_tool_call_kind(&mut params, &known);
        assert_eq!(params["toolCall"]["kind"], "edit");
    }
}
