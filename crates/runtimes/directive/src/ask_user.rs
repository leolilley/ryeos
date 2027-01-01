//! The built-in `ask_user` tool: a run asks a person a question and waits.
//!
//! The model sends a prompt and a closed set of options. The runtime records
//! the call like any other tool call, then asks the daemon
//! (`runtime.request_input`), which judges the run's right to ask, writes the
//! request to the chain and stops the run before the tool's result. The run
//! settles `continued`; the successor it resumes as re-drives this same call,
//! and the daemon answers it with the option a person chose. The model is not
//! sampled again in between: the result is the answer.

use ryeos_runtime::callback_client::CallbackClient;
use serde_json::{Value, json};

/// The capability that admits `ask_user`: the tool's own execute capability.
pub(crate) const ASK_CAPABILITY: &str = "ryeos.execute.tool.ryeos/core/ask_user";

/// The most options the runtime sends; the node's policy bounds the rest.
const MAX_OPTIONS_SENT: usize = 64;

/// The `ask_user` tool's input schema.
pub(crate) fn input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "prompt": {
                "type": "string",
                "description": "The question to put to the person."
            },
            "options": {
                "type": "array",
                "description": "The answers the person may choose from.",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "A short stable id for the option."},
                        "label": {"type": "string", "description": "What the person sees."}
                    },
                    "required": ["id", "label"]
                }
            }
        },
        "required": ["prompt", "options"]
    })
}

/// One question as the model put it.
pub(crate) struct Question {
    prompt: String,
    options: Vec<(String, String)>,
}

/// Check one `ask_user` call's arguments.
pub(crate) fn parse(raw_args: &str) -> Result<Question, String> {
    let value: Value = serde_json::from_str(raw_args)
        .map_err(|error| format!("ask_user arguments are not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "ask_user takes an object with `prompt` and `options`".to_string())?;
    if object.keys().any(|key| key != "prompt" && key != "options") {
        return Err("ask_user takes only `prompt` and `options`".to_string());
    }
    let prompt = object
        .get("prompt")
        .and_then(Value::as_str)
        .ok_or_else(|| "ask_user needs `prompt`, a string".to_string())?
        .to_string();
    let listed = object
        .get("options")
        .and_then(Value::as_array)
        .ok_or_else(|| "ask_user needs `options`, a list".to_string())?;
    if listed.len() > MAX_OPTIONS_SENT {
        return Err(format!("ask_user takes at most {MAX_OPTIONS_SENT} options"));
    }
    let mut options = Vec::with_capacity(listed.len());
    for option in listed {
        let (Some(id), Some(label)) = (
            option.get("id").and_then(Value::as_str),
            option.get("label").and_then(Value::as_str),
        ) else {
            return Err("each option needs `id` and `label`, strings".to_string());
        };
        options.push((id.to_string(), label.to_string()));
    }
    Ok(Question { prompt, options })
}

impl Question {
    /// The body of `runtime.request_input` for the tool call `call_id`.
    pub(crate) fn wire(&self, call_id: &str) -> Value {
        json!({
            "call_id": call_id,
            "prompt": self.prompt,
            "options": self
                .options
                .iter()
                .map(|(id, label)| json!({"option_id": id, "label": label}))
                .collect::<Vec<_>>(),
        })
    }

    fn label_of(&self, option_id: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(id, _)| id == option_id)
            .map(|(_, label)| label.as_str())
    }
}

/// What the daemon did with a request.
pub(crate) enum Asked {
    /// A person answered: the tool's result.
    Answered(Value),
    /// The run is stopped waiting for the answer: settle `continued`, leave
    /// this call uncommitted.
    Parked,
}

/// Read the daemon's answer to `runtime.request_input`.
pub(crate) fn read(question: &Question, response: &Value) -> Result<Asked, String> {
    match response.get("state").and_then(Value::as_str) {
        Some("answered") => {
            let option_id = response
                .get("option_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "the daemon's answer names no option".to_string())?;
            Ok(Asked::Answered(json!({
                "option_id": option_id,
                "label": question.label_of(option_id),
            })))
        }
        Some("parked") => Ok(Asked::Parked),
        _ => Err("the daemon's reply to the request is not recognised".to_string()),
    }
}

/// The code of an `ask_user` call whose arguments are refused.
const ASK_USER_REFUSED_CODE: &str = "ask_user_refused";

/// The error body of an `ask_user` call refused before it reached the daemon.
pub(crate) fn error_body(message: &str) -> String {
    serde_json::to_string(&json!({
        "error": {"code": ASK_USER_REFUSED_CODE, "message": message}
    }))
    .unwrap_or_else(|_| format!("{{\"error\":{{\"code\":\"{ASK_USER_REFUSED_CODE}\"}}}}"))
}

/// What one `ask_user` call came to.
pub(crate) enum AskUser {
    Answered(Value),
    Refused(String),
    /// The run is stopped awaiting the answer.
    Parked,
    OutcomeUnknown(String),
}

/// One `ask_user` call: ask the daemon and say what came of it.
pub(crate) async fn ask(
    callback: &CallbackClient,
    operation_id: &str,
    raw_args: &str,
    malformed: Option<&ryeos_runtime::MalformedCall>,
) -> AskUser {
    if malformed.is_some() {
        return AskUser::Refused(error_body("the call's arguments are malformed"));
    }
    let question = match parse(raw_args) {
        Ok(question) => question,
        Err(message) => return AskUser::Refused(error_body(&message)),
    };
    match callback.request_input(question.wire(operation_id)).await {
        Ok(response) => match read(&question, &response) {
            Ok(Asked::Answered(answer)) => AskUser::Answered(answer),
            Ok(Asked::Parked) => AskUser::Parked,
            Err(message) => AskUser::Refused(error_body(&message)),
        },
        Err(error) if error.runtime_action_outcome_unknown() => {
            AskUser::OutcomeUnknown(error.to_string())
        }
        Err(error) => AskUser::Refused(crate::runner::callback_error_envelope(&error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_question_and_builds_its_wire_body() {
        let question = parse(
            r#"{"prompt":"Ship it?","options":[{"id":"yes","label":"Yes"},{"id":"no","label":"No"}]}"#,
        )
        .unwrap();
        let wire = question.wire("op-1");
        assert_eq!(wire["call_id"], "op-1");
        assert_eq!(wire["options"][1]["option_id"], "no");
    }

    #[test]
    fn refuses_bad_arguments() {
        assert!(parse("[]").is_err());
        assert!(parse(r#"{"prompt":"x"}"#).is_err());
        assert!(parse(r#"{"prompt":"x","options":[{"id":"a"}]}"#).is_err());
        assert!(parse(r#"{"prompt":"x","options":[],"extra":1}"#).is_err());
    }

    #[test]
    fn reads_answered_and_parked_replies() {
        let question = parse(r#"{"prompt":"x","options":[{"id":"a","label":"Alpha"}]}"#).unwrap();
        match read(&question, &json!({"state": "answered", "option_id": "a"})).unwrap() {
            Asked::Answered(value) => assert_eq!(value["label"], "Alpha"),
            Asked::Parked => panic!("answered reply read as parked"),
        }
        assert!(matches!(
            read(&question, &json!({"state": "parked", "ask_id": "k"})).unwrap(),
            Asked::Parked
        ));
        assert!(read(&question, &json!({})).is_err());
    }
}
